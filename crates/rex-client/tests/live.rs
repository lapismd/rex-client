//! Tests against a real Rex Server. Ignored unless `REX_LIVE=1`; run them
//! with `pnpm test:live`.

use std::sync::Arc;
use std::time::Duration;

use rex_client::methods::{CreateSession, InitialWindow, LayoutSpec, OwnMode, Ticket};
use rex_client::socket_path::default_socket_path;
use rex_client::transport::RexTransport;
use rex_client::{
    ClientInfo, ControlConnection, ControlOptions, StreamEnd, StreamEvent, TerminalStream,
    UnixTransport,
};
use serde_json::json;

fn live() -> Option<UnixTransport> {
    if std::env::var("REX_LIVE").as_deref() != Ok("1") {
        return None;
    }
    Some(UnixTransport::new(
        default_socket_path().expect("REX_SERVER or the default socket"),
    ))
}

#[tokio::test]
#[ignore = "needs a real Rex Server; set REX_LIVE=1"]
async fn live_session_round_trip() {
    let Some(transport) = live() else { return };
    let transport: Arc<dyn RexTransport> = Arc::new(transport);
    let (control, _events) = ControlConnection::connect(
        transport.as_ref(),
        ControlOptions::new(ClientInfo::app(
            "rex-client-live-test",
            env!("CARGO_PKG_VERSION"),
        )),
    )
    .await
    .unwrap();
    assert!(control.info().api_revision >= 18);
    control.server_status().await.unwrap();

    let created = control
        .session_create(&CreateSession {
            label: Some(format!("rex-client-live-{}", std::process::id())),
            initial_windows: vec![InitialWindow {
                window_label: None,
                layout: LayoutSpec::shell(),
            }],
        })
        .await
        .unwrap();
    let session = created.session_id.clone();
    let attached = control.session_attach(&session).await.unwrap();
    let block = attached.value.view.windows[0].layers[0]
        .layout
        .as_ref()
        .unwrap()
        .first_block()
        .to_owned();
    control
        .session_own_block(&session, std::slice::from_ref(&block), OwnMode::Request)
        .await
        .unwrap();
    let ticket = control
        .data_connect_terminal(&session, &block)
        .await
        .unwrap();
    let mut stream = TerminalStream::open(transport.clone(), &ticket.ticket)
        .await
        .unwrap();
    control
        .terminal_write(&session, &block, "echo rex-client-live\n")
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut snapshot = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&seen).contains("rex-client-live") {
        let events = tokio::time::timeout_at(deadline, stream.next())
            .await
            .expect("output in time")
            .expect("stream open");
        for event in events {
            match event {
                StreamEvent::SnapshotComplete => snapshot = true,
                StreamEvent::Output(bytes) => seen.extend(bytes),
                StreamEvent::Message(_) => {}
            }
        }
    }
    assert!(snapshot);
    assert!(
        !control
            .terminal_format_vt(&session, &block)
            .await
            .unwrap()
            .is_empty()
    );
    let size = control.terminal_size(&session, &block).await.unwrap();
    assert!(size.columns > 0 && size.rows > 0, "{size:?}");
    control
        .call_value("session.destroy", json!({ "session_id": session }))
        .await
        .unwrap();
    control.close().await;
}

/// A block with no data source of the requested name ends its stream as
/// unavailable (close 1008), which `StreamEnd::Unavailable` reports.
#[tokio::test]
#[ignore = "needs a real Rex Server; set REX_LIVE=1"]
async fn live_a_missing_data_source_ends_unavailable() {
    let Some(transport) = live() else { return };
    let transport: Arc<dyn RexTransport> = Arc::new(transport);
    let (control, _events) = ControlConnection::connect(
        transport.as_ref(),
        ControlOptions::new(ClientInfo::app(
            "rex-client-live-test",
            env!("CARGO_PKG_VERSION"),
        )),
    )
    .await
    .unwrap();
    let created = control
        .session_create(&CreateSession {
            label: Some(format!(
                "rex-client-live-unavailable-{}",
                std::process::id()
            )),
            initial_windows: vec![InitialWindow {
                window_label: None,
                layout: LayoutSpec::shell(),
            }],
        })
        .await
        .unwrap();
    let session = created.session_id.clone();
    let attached = control.session_attach(&session).await.unwrap();
    let block = attached.value.view.windows[0].layers[0]
        .layout
        .as_ref()
        .unwrap()
        .first_block()
        .to_owned();
    let ticket: Ticket = serde_json::from_value(
        control
            .call_value(
                "data.connect",
                json!({
                    "session_id": session,
                    "block_id": block,
                    "data_ref_id": "lapis-no-such-data",
                    "subprotocol": rex_client::TERMINAL_SUBPROTOCOL,
                }),
            )
            .await
            .unwrap()
            .value,
    )
    .unwrap();
    let end = match TerminalStream::open(transport.clone(), &ticket.ticket).await {
        Ok(mut stream) => loop {
            match tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("the stream ends in time")
            {
                Ok(_) => continue,
                Err(end) => break end,
            }
        },
        Err(error) => panic!("the handshake succeeds before the close: {error}"),
    };
    control
        .call_value("session.destroy", json!({ "session_id": session }))
        .await
        .unwrap();
    control.close().await;
    assert!(
        matches!(end, StreamEnd::Unavailable { .. }),
        "unexpected end: {end:?}"
    );
    assert!(!end.resumable());
}
/// The effective uid: the owner of a file this process creates.
fn own_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    let probe = std::env::temp_dir().join(format!("rex-client-uid-{}", std::process::id()));
    std::fs::write(&probe, b"").unwrap();
    let uid = std::fs::metadata(&probe).unwrap().uid();
    let _ = std::fs::remove_file(&probe);
    uid
}

/// A real Rex Server on another machine, reached through the local end of
/// `ssh -L` named by `REX_FORWARDED_SOCKET`, with the owner-only policy.
#[tokio::test]
#[ignore = "needs a forwarded Rex Server; set REX_LIVE=1 and REX_FORWARDED_SOCKET"]
async fn live_forwarded_socket() {
    if std::env::var("REX_LIVE").as_deref() != Ok("1") {
        return;
    }
    let Ok(path) = std::env::var("REX_FORWARDED_SOCKET") else {
        return;
    };
    let transport =
        UnixTransport::new(path).with_policy(rex_client::SocketPolicy::OwnedBy(own_uid()));
    let (control, _events) = ControlConnection::connect(
        &transport,
        ControlOptions::new(ClientInfo::app(
            "rex-client-live-test",
            env!("CARGO_PKG_VERSION"),
        )),
    )
    .await
    .unwrap();
    assert!(control.info().api_revision >= 18);
    let status = control.server_status().await.unwrap();
    assert!(status.host_id.is_some(), "a forwarded Rex reports its host");
    control.session_list().await.unwrap();
    control.close().await;
}
