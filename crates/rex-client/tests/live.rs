//! Tests against a real Rex Server. Ignored unless `REX_LIVE=1`; run them
//! with `pnpm test:live`.

use std::sync::Arc;
use std::time::Duration;

use rex_client::methods::{CreateSession, InitialWindow, LayoutSpec, OwnMode, Ticket};
use rex_client::server::read_server_info;
use rex_client::socket_path::default_socket_path;
use rex_client::transport::RexTransport;
use rex_client::{
    ClientInfo, ControlConnection, ControlEvent, ControlOptions, StreamEnd, StreamEvent,
    TerminalStream, UnixTransport,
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
async fn live_server_info_is_read_only() {
    let Some(transport) = live() else { return };
    let info = read_server_info(
        &transport,
        ClientInfo::app("rex-client-live-server-info", env!("CARGO_PKG_VERSION")),
    )
    .await
    .expect("read live Rex information");
    assert!(
        (rex_client::API_MIN_REVISION..=rex_client::API_REVISION)
            .contains(&info.negotiated_revision)
    );
    assert!(info.status.server.pid > 0);
    if let Some(version) = info.version {
        assert!(!version.rex_version.is_empty());
    }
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
    let transfer = if control.info().api_server_revision >= rex_client::WINDOW_TRANSFER_REVISION {
        let destination = control
            .session_create(&CreateSession {
                label: Some(format!("rex-client-live-transfer-{}", std::process::id())),
                ..Default::default()
            })
            .await
            .unwrap();
        control
            .session_attach(&destination.session_id)
            .await
            .unwrap();
        let window = &attached.value.view.windows[0].window_id;
        let moved = control
            .session_transfer_window(&session, window, &destination.session_id, None, true)
            .await;
        let view = control.session_view(&destination.session_id).await;
        control
            .call_value(
                "session.destroy",
                json!({"session_id": destination.session_id}),
            )
            .await
            .unwrap();
        Some((moved, view, window.clone()))
    } else {
        None
    };
    control
        .call_value("session.destroy", json!({ "session_id": session }))
        .await
        .unwrap();
    control.close().await;
    if let Some((moved, view, window)) = transfer {
        let view = view.unwrap().value;
        assert_eq!(moved.unwrap().to_revision, view.revision);
        assert_eq!(view.active_window_id, Some(window));
    }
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

/// A program's OSC 7501 report reaches a connection that follows every
/// session with `event_scope: "all"` and never attached this one, and the
/// typed `process` and `program_status` calls agree with it (RXC-CTRL-013,
/// RXC-CTRL-014).
#[tokio::test]
#[ignore = "needs a real Rex Server; set REX_LIVE=1"]
async fn live_program_status_reports_reach_an_unattached_follower() {
    use rex_client::methods::EventScope;
    use rex_client::protocol::TerminalEvent;

    let Some(transport) = live() else { return };
    let info = || ClientInfo::app("rex-client-live-test", env!("CARGO_PKG_VERSION"));
    let (control, _events) = ControlConnection::connect(&transport, ControlOptions::new(info()))
        .await
        .unwrap();
    let (follower, mut events) =
        ControlConnection::connect(&transport, ControlOptions::new(info()))
            .await
            .unwrap();
    follower
        .session_attach_all_scoped(EventScope::All)
        .await
        .unwrap();
    let created = control
        .session_create(&CreateSession {
            label: Some(format!("rex-client-live-status-{}", std::process::id())),
            initial_windows: vec![InitialWindow {
                window_label: None,
                layout: LayoutSpec::shell(),
            }],
        })
        .await
        .unwrap();
    let session = created.session_id.clone();
    let block = created.initial_windows.unwrap()[0]
        .block_ids
        .clone()
        .unwrap()[0]
        .clone();
    control.session_attach(&session).await.unwrap();
    // "Lapis live" in base64.
    control
        .terminal_write(
            &session,
            &block,
            "printf '\\033]7501;state=blocked:kind=question:app=lapis-live:msg=TGFwaXMgbGl2ZQ==\\033\\\\'\n",
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let record = loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("a program_status_changed event in time")
            .expect("follower open");
        let ControlEvent::Event { payload, .. } = event else {
            panic!("follower closed")
        };
        let Some((id, event)) = payload.session_event() else {
            continue;
        };
        if id != session {
            continue;
        }
        if let Some(TerminalEvent::ProgramStatusChanged { id, record, .. }) =
            event.block_event().and_then(|event| event.terminal_event())
        {
            assert_eq!(id, "");
            break record;
        }
    };
    assert_eq!(record.state, "blocked");
    assert_eq!(record.kind.as_deref(), Some("question"));
    assert_eq!(record.app.as_deref(), Some("lapis-live"));
    assert_eq!(record.msg.as_deref(), Some("Lapis live"));

    let listed = control
        .terminal_program_status(&session, &block)
        .await
        .unwrap();
    assert!(
        listed
            .value
            .iter()
            .any(|record| record.app.as_deref() == Some("lapis-live")),
        "{listed:?}"
    );
    let process = control.terminal_process(&session, &block).await.unwrap();
    assert!(process.value.foreground.is_some(), "{process:?}");
    control.terminal_title(&session, &block).await.unwrap();
    control
        .call_value("session.destroy", json!({ "session_id": session }))
        .await
        .unwrap();
    follower.close().await;
    control.close().await;
}
