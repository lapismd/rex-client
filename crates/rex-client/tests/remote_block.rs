//! A terminal block on another host streams through the session's server.
//! The fixtures and what they model are described in
//! `fixtures/remote-block/README.md`.

use std::sync::Arc;

use rex_client::snapshot::{TAG_FINISH, encode_snapshot};
use rex_client::testkit::{FakeReply, FakeRex, FakeStreamEnd, FakeStreamScript};
use rex_client::transport::RexTransport;
use rex_client::view::SessionView;
use rex_client::{
    ClientInfo, ControlConnection, ControlOptions, StreamEnd, StreamEvent, TerminalStream,
};
use serde_json::{Value, json};

const STATUS: &str = include_str!("../fixtures/remote-block/server-status.json");
const VIEW: &str = include_str!("../fixtures/remote-block/session-view.json");
const SESSION: &str = "session:00000000-0000-4000-8000-000000000001";
const REMOTE: &str = "block:00000000-0000-4000-8000-000000000101";
const NONCE: u64 = 7;
/// `AQEBAQEBAQEBAQEBAQEBAQ` decoded.
const TICKET: [u8; 16] = [1; 16];

fn fixture(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn fake() -> FakeRex {
    let rex = FakeRex::new();
    rex.on_request(|method, _| match method {
        "server.status" => FakeReply::Ok(fixture(STATUS)),
        "session.view" => FakeReply::Ok(fixture(VIEW)),
        "data.connect" => {
            FakeReply::Ok(json!({"ticket": "AQEBAQEBAQEBAQEBAQEBAQ", "expires_in_ms": 60000}))
        }
        _ => FakeReply::Ok(json!({})),
    });
    rex
}

fn script(end: FakeStreamEnd, data: Vec<u8>) -> FakeStreamScript {
    FakeStreamScript {
        token: [2; 16],
        nonce: NONCE,
        retention_ms: 60_000,
        data,
        chunk: 64,
        drop_after: None,
        end,
    }
}

async fn open(rex: &FakeRex) -> TerminalStream {
    let (control, _events) = ControlConnection::connect(
        &rex.transport(),
        ControlOptions::new(ClientInfo::app("rex-client-tests", "0.1.0")),
    )
    .await
    .unwrap();
    let ticket = control
        .data_connect_terminal(SESSION, REMOTE)
        .await
        .unwrap();
    let transport: Arc<dyn RexTransport> = Arc::new(rex.transport());
    TerminalStream::open(transport, &ticket.ticket)
        .await
        .unwrap()
}

#[test]
fn the_view_keeps_each_blocks_host() {
    let status: Value = fixture(STATUS);
    let view = SessionView::decode(fixture(VIEW)).unwrap();
    let blocks = &view.windows[0].layers[0].blocks;
    assert_eq!(blocks[0].host_id.as_deref(), status["host_id"].as_str());
    assert_ne!(blocks[1].host_id.as_deref(), status["host_id"].as_str());
    assert!(blocks[1].is_terminal());
    assert_eq!(blocks[1].block_id, REMOTE);
}

#[tokio::test]
async fn a_remote_block_streams_like_a_local_one() {
    let rex = fake();
    let mut data = encode_snapshot(&[(1, b"grid"), (TAG_FINISH, b"")]);
    data.extend_from_slice(b"remote$ ");
    rex.register_stream(
        TICKET,
        script(FakeStreamEnd::Close(4000, "block closed".into()), data),
    );
    let mut stream = open(&rex).await;
    let mut output = Vec::new();
    let end = loop {
        match stream.next().await {
            Ok(events) => events.into_iter().for_each(|event| {
                if let StreamEvent::Output(bytes) = event {
                    output.extend(bytes);
                }
            }),
            Err(end) => break end,
        }
    };
    assert_eq!(output, b"remote$ ");
    assert_eq!(end, StreamEnd::BlockClosed);
    // The ticket request names the block only: no host or route.
    let requests = rex.requests();
    let (_, params) = requests
        .iter()
        .find(|(method, _)| method == "data.connect")
        .unwrap();
    let mut keys: Vec<_> = params.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        ["block_id", "data_ref_id", "session_id", "subprotocol"]
    );
    assert_eq!(params["block_id"], REMOTE);
}

#[tokio::test]
async fn a_block_without_a_data_source_ends_unavailable() {
    let rex = fake();
    rex.register_stream(
        TICKET,
        script(
            FakeStreamEnd::Close(1008, "data provider unavailable".into()),
            Vec::new(),
        ),
    );
    let mut stream = open(&rex).await;
    let end = loop {
        if let Err(end) = stream.next().await {
            break end;
        }
    };
    assert!(!end.resumable());
    assert_eq!(
        end,
        StreamEnd::Unavailable {
            reason: "data provider unavailable".into()
        }
    );
}
