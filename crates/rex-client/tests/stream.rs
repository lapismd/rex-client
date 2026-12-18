//! Terminal data streams against the fake Rex Server.

use std::sync::Arc;

use rex_client::apc::RexMessage;
use rex_client::handshake::{DataTicket, RejectReason};
use rex_client::snapshot::{TAG_FINISH, encode_snapshot};
use rex_client::testkit::{FakeRex, FakeStreamEnd, FakeStreamScript};
use rex_client::transport::RexTransport;
use rex_client::{RexError, StreamEnd, StreamEvent, TerminalStream};

const NONCE: u64 = 0x0102_0304;
const TICKET: [u8; 16] = [1; 16];

fn stream_bytes() -> (Vec<u8>, Vec<u8>) {
    let mut data = encode_snapshot(&[(1, &[0xaa; 300]), (3, b"modes"), (TAG_FINISH, b"")]);
    let mut expected = Vec::new();
    let resize = format!(
        "\x1b_rex1;{NONCE};{{\"type\":\"resize\",\"cols\":100,\"rows\":30,\"cell_width_px\":0,\"cell_height_px\":0,\"owner\":null}}\x1b\\"
    );
    data.extend_from_slice(resize.as_bytes());
    for line in 0..40 {
        let text = format!("line {line}\r\n");
        data.extend_from_slice(text.as_bytes());
        expected.extend_from_slice(text.as_bytes());
    }
    // A program printing a look-alike with the wrong nonce passes through.
    let fake = b"\x1b_rex1;1;{\"type\":\"child_exited\",\"exit_code\":9}\x1b\\";
    data.extend_from_slice(fake);
    expected.extend_from_slice(fake);
    let exited = format!("\x1b_rex1;{NONCE};{{\"type\":\"child_exited\",\"exit_code\":0}}\x1b\\");
    data.extend_from_slice(exited.as_bytes());
    (data, expected)
}

fn script(data: Vec<u8>, drop_after: Option<usize>, end: FakeStreamEnd) -> FakeStreamScript {
    FakeStreamScript {
        token: [2; 16],
        nonce: NONCE,
        retention_ms: 60_000,
        data,
        chunk: 37,
        drop_after,
        end,
    }
}

struct Collected {
    output: Vec<u8>,
    messages: Vec<RexMessage>,
    snapshots: usize,
}

async fn collect(stream: &mut TerminalStream, collected: &mut Collected) -> StreamEnd {
    loop {
        match stream.next().await {
            Ok(events) => {
                for event in events {
                    match event {
                        StreamEvent::SnapshotComplete => collected.snapshots += 1,
                        StreamEvent::Output(bytes) => collected.output.extend(bytes),
                        StreamEvent::Message(message) => collected.messages.push(message),
                    }
                }
            }
            Err(end) => return end,
        }
    }
}

fn empty() -> Collected {
    Collected {
        output: Vec::new(),
        messages: Vec::new(),
        snapshots: 0,
    }
}

fn transport(rex: &FakeRex) -> Arc<dyn RexTransport> {
    Arc::new(rex.transport())
}

#[tokio::test]
async fn a_stream_skips_the_snapshot_and_extracts_messages() {
    let rex = FakeRex::new();
    let (data, expected) = stream_bytes();
    let total = data.len() as u64;
    rex.register_stream(
        TICKET,
        script(
            data,
            None,
            FakeStreamEnd::Close(4000, "block closed".into()),
        ),
    );
    let mut stream = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET))
        .await
        .unwrap();
    assert_eq!(stream.retention().as_secs(), 60);
    let mut collected = empty();
    let end = collect(&mut stream, &mut collected).await;
    assert_eq!(end, StreamEnd::BlockClosed);
    assert!(!end.resumable());
    assert_eq!(collected.snapshots, 1);
    assert_eq!(collected.output, expected);
    assert_eq!(
        collected.messages,
        vec![
            RexMessage::Resize {
                cols: 100,
                rows: 30,
                cell_width_px: 0,
                cell_height_px: 0,
                owner: None
            },
            RexMessage::ChildExited { exit_code: 0 }
        ]
    );
    assert_eq!(stream.received(), total);
}

#[tokio::test]
async fn a_dropped_stream_resumes_with_the_exact_byte_count() {
    let rex = FakeRex::new();
    let (data, expected) = stream_bytes();
    let drop_after = data.len() / 2 + 3;
    rex.register_stream(
        TICKET,
        script(
            data,
            Some(drop_after),
            FakeStreamEnd::Close(1000, "".into()),
        ),
    );
    let mut stream = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET))
        .await
        .unwrap();
    let mut collected = empty();
    let end = collect(&mut stream, &mut collected).await;
    assert!(end.resumable(), "a drop is resumable: {end:?}");
    assert_eq!(stream.received(), drop_after as u64);
    stream.resume().await.unwrap();
    let end = collect(&mut stream, &mut collected).await;
    assert_eq!(end, StreamEnd::Ended);
    assert_eq!(rex.resumes(), vec![drop_after as u64]);
    assert_eq!(collected.output, expected, "no byte lost or repeated");
    assert_eq!(collected.snapshots, 1);
    assert_eq!(collected.messages.len(), 2);
}

#[tokio::test]
async fn a_wrong_resume_count_is_rejected() {
    let rex = FakeRex::new();
    let (data, _) = stream_bytes();
    let drop_after = data.len() / 2;
    rex.register_stream(TICKET, script(data, Some(drop_after), FakeStreamEnd::Hold));
    let mut stream = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET))
        .await
        .unwrap();
    let end = collect(&mut stream, &mut empty()).await;
    assert!(end.resumable());
    // Pretend more bytes arrived than the server sent.
    stream.consume(b"xyz").unwrap();
    match stream.resume().await {
        Err(RexError::Rejected(RejectReason::Malformed)) => {}
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn an_unknown_or_reused_ticket_is_rejected() {
    let rex = FakeRex::new();
    let (data, _) = stream_bytes();
    rex.register_stream(TICKET, script(data, None, FakeStreamEnd::Hold));
    let first = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET)).await;
    assert!(first.is_ok());
    for ticket in [TICKET, [9; 16]] {
        match TerminalStream::open(transport(&rex), &DataTicket::from_bytes(ticket)).await {
            Err(RexError::Rejected(RejectReason::InvalidCredential)) => {}
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[tokio::test]
async fn close_codes_map_to_stream_ends() {
    for (code, expected) in [
        (1000, StreamEnd::Ended),
        (4000, StreamEnd::BlockClosed),
        (1013, StreamEnd::ReconnectRequired),
        (
            1008,
            StreamEnd::Unavailable {
                reason: "data provider unavailable".into(),
            },
        ),
        (
            1011,
            StreamEnd::Dropped {
                code: 1011,
                reason: "data provider failed".into(),
            },
        ),
    ] {
        let rex = FakeRex::new();
        let (data, _) = stream_bytes();
        let reason = match code {
            1011 => "data provider failed",
            1008 => "data provider unavailable",
            _ => "",
        };
        rex.register_stream(
            TICKET,
            script(data, None, FakeStreamEnd::Close(code, reason.into())),
        );
        let mut stream = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET))
            .await
            .unwrap();
        let end = collect(&mut stream, &mut empty()).await;
        assert_eq!(end.resumable(), code == 1011, "code {code}");
        assert_eq!(end, expected, "code {code}");
    }
}

#[tokio::test]
async fn a_corrupt_snapshot_ends_the_stream() {
    let rex = FakeRex::new();
    let mut data = encode_snapshot(&[(1, b"grid"), (TAG_FINISH, b"")]);
    data[22] ^= 0xff;
    rex.register_stream(TICKET, script(data, None, FakeStreamEnd::Hold));
    let mut stream = TerminalStream::open(transport(&rex), &DataTicket::from_bytes(TICKET))
        .await
        .unwrap();
    let end = collect(&mut stream, &mut empty()).await;
    assert!(matches!(end, StreamEnd::Failed { .. }), "{end:?}");
    assert!(!end.resumable());
}

#[tokio::test]
async fn websocket_authority_follows_the_transport() {
    use rex_client::{CONTROL_PATH, ClientInfo, ControlConnection, ControlOptions, DATA_PATH};
    for (authority, expected) in [
        (None, "localhost"),
        (Some("rex.test.ts.net"), "rex.test.ts.net"),
    ] {
        let rex = FakeRex::new();
        let transport = Arc::new(rex.transport().with_websocket_authority(authority));
        let (control, _events) = ControlConnection::connect(
            transport.as_ref(),
            ControlOptions::new(ClientInfo::app("test", "1")),
        )
        .await
        .unwrap();
        let (data, _) = stream_bytes();
        rex.register_stream(
            TICKET,
            script(data, Some(100), FakeStreamEnd::Close(4000, "done".into())),
        );
        let mut stream = TerminalStream::open(transport, &DataTicket::from_bytes(TICKET))
            .await
            .unwrap();
        let _ = collect(&mut stream, &mut empty()).await;
        stream.resume().await.unwrap();
        assert_eq!(
            rex.upgrades(),
            [CONTROL_PATH, DATA_PATH, DATA_PATH].map(|path| (path.into(), expected.into()))
        );
        control.close().await;
    }
}

#[tokio::test]
async fn invalid_authority_never_opens_a_stream() {
    use rex_client::transport::{OpenFuture, open_websocket};
    struct Invalid(&'static str);
    impl RexTransport for Invalid {
        fn websocket_authority(&self) -> Option<&str> {
            Some(self.0)
        }
        fn open(&self) -> OpenFuture<'_> {
            panic!("opened before validation")
        }
    }
    for host in [
        "",
        "user@host",
        "host/path",
        "host:443",
        "host?x",
        "host#fragment",
        "host\r\nx: injected",
        "a..b",
        "-bad",
        "bad-",
    ] {
        assert!(matches!(
            open_websocket(&Invalid(host), "/api/control", "rex.control.v1", 512).await,
            Err(RexError::Protocol(_))
        ));
    }
}
