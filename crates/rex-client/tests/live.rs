//! Tests against a real Rex Server. Ignored unless `REX_LIVE=1`; run them
//! with `pnpm test:live`.

use std::sync::Arc;
use std::time::Duration;

use rex_client::methods::{CreateSession, InitialWindow, LayoutSpec, OwnMode};
use rex_client::socket_path::default_socket_path;
use rex_client::transport::RexTransport;
use rex_client::{
    ClientInfo, ControlConnection, ControlOptions, StreamEvent, TerminalStream, UnixTransport,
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
    control
        .call_value("session.destroy", json!({ "session_id": session }))
        .await
        .unwrap();
    control.close().await;
}
