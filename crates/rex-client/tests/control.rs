//! Control connection behavior against the fake Rex Server.

use std::sync::Arc;
use std::time::Duration;

use rex_client::control::{CloseCause, ControlEvent};
use rex_client::methods::{LayerState, OwnMode, Side, SplitDirection};
use rex_client::ordered::OrderedWriter;
use rex_client::testkit::{FakeReply, FakeRex, FakeWelcome, session_event};
use rex_client::{ClientInfo, ControlConnection, ControlOptions, ErrorCode, RexError};
use serde_json::{Value, json};
use tokio::sync::mpsc::UnboundedReceiver;

fn options() -> ControlOptions {
    ControlOptions::new(ClientInfo::app("rex-client-tests", "0.1.0"))
}

async fn connect(rex: &FakeRex) -> (ControlConnection, UnboundedReceiver<ControlEvent>) {
    ControlConnection::connect(&rex.transport(), options())
        .await
        .expect("connect")
}

async fn next_event(events: &mut UnboundedReceiver<ControlEvent>) -> ControlEvent {
    tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("event in time")
        .expect("event channel open")
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn hello_offers_revisions_18_to_22_and_accepts_18() {
    let rex = FakeRex::new();
    rex.set_welcome(FakeWelcome {
        api_revision: 18,
        ..Default::default()
    });
    let (control, _events) = connect(&rex).await;
    let hello = &rex.hellos()[0];
    assert_eq!(control.info().api_revision, 18);
    assert_eq!(hello["api_revision"], 22);
    assert_eq!(hello["api_min_revision"], 18);
    assert_eq!(hello["client"]["kind"], "app");
    assert!(hello.get("reconnect_token").is_none());
    assert_eq!(control.info().client_id.as_deref(), Some("client:fake"));
    assert!(!control.info().resumed);
    assert_eq!(control.info().max_message_bytes, 1024 * 1024);
    assert!(control.reconnect_token().is_some());
    assert!(!format!("{:?}", control.reconnect_token()).contains("fake-reconnect"));
}

#[tokio::test]
async fn a_refused_connection_reports_the_close_code() {
    let rex = FakeRex::new();
    rex.set_welcome(FakeWelcome {
        refuse: Some((1008, "no common API revision: update the client".into())),
        ..FakeWelcome::default()
    });
    let error = ControlConnection::connect(&rex.transport(), options())
        .await
        .unwrap_err();
    match error {
        RexError::Closed { code, reason } => {
            assert_eq!(code, 1008);
            assert!(reason.contains("no common API revision"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn responses_are_matched_by_id_in_any_order() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Silent);
    let (control, _events) = connect(&rex).await;
    let control = Arc::new(control);
    let first = tokio::spawn({
        let control = control.clone();
        async move { control.call_value("first", json!({})).await }
    });
    settle().await;
    let second = tokio::spawn({
        let control = control.clone();
        async move { control.call_value("second", json!({})).await }
    });
    settle().await;
    rex.emit_raw(r#"{"type":"response","id":"2","seq":0,"payload":{"which":"second"}}"#);
    rex.emit_raw(r#"{"type":"response","id":"1","seq":0,"payload":{"which":"first"}}"#);
    assert_eq!(first.await.unwrap().unwrap().value["which"], "first");
    assert_eq!(second.await.unwrap().unwrap().value["which"], "second");
}

#[tokio::test]
async fn server_errors_keep_code_message_and_status() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::error("conflict", 409));
    let (control, _events) = connect(&rex).await;
    let error = control
        .call_value("session.view", json!({"session_id": "session:x"}))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(&ErrorCode::Conflict));
    let RexError::Server(server) = error else {
        panic!("not a server error")
    };
    assert_eq!(server.status, 409);
    assert!(server.is_conflict());
}

#[tokio::test]
async fn events_around_a_response_follow_the_merge_rule() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::WithEvents {
        before: vec![session_event(
            "session:s",
            "window_created",
            json!({"window_id": "window:a", "label": "a"}),
        )],
        after: vec![session_event(
            "session:s",
            "session_view_changed",
            json!({"revision": 9}),
        )],
        reply: Box::new(FakeReply::Ok(json!({"ok": true}))),
    });
    let (control, mut events) = connect(&rex).await;
    let reply = control.call_value("session.view", json!({})).await.unwrap();
    assert_eq!(reply.seq, 1);
    let ControlEvent::Event { seq: first, .. } = next_event(&mut events).await else {
        panic!("expected an event")
    };
    let ControlEvent::Event {
        seq: second,
        payload,
    } = next_event(&mut events).await
    else {
        panic!("expected an event")
    };
    assert!(reply.covers(first));
    assert!(!reply.covers(second));
    let (session, event) = payload.session_event().unwrap();
    assert_eq!(session, "session:s");
    assert_eq!(event.view_revision(), Some(9));
}

#[tokio::test]
async fn a_sequence_gap_ends_the_connection() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Ok(json!({})));
    let (control, mut events) = connect(&rex).await;
    rex.emit_event(json!({"type": "keymap_changed", "payload": {}}));
    assert!(matches!(
        next_event(&mut events).await,
        ControlEvent::Event { seq: 1, .. }
    ));
    rex.emit_raw(r#"{"type":"event","seq":3,"payload":{"type":"hosts_changed","payload":{}}}"#);
    assert_eq!(
        next_event(&mut events).await,
        ControlEvent::Closed(CloseCause::SeqGap {
            expected: 2,
            received: 3
        })
    );
    assert!(matches!(
        control.call_value("server.status", json!({})).await,
        Err(RexError::SeqGap {
            expected: 2,
            received: 3
        })
    ));
}

#[tokio::test]
async fn unknown_message_types_are_skipped() {
    let rex = FakeRex::new();
    let (_control, mut events) = connect(&rex).await;
    rex.emit_raw(r#"{"type":"something_new","detail":1}"#);
    rex.emit_event(json!({"type": "brand_new_event", "payload": {"x": 1}}));
    let ControlEvent::Event { seq, payload } = next_event(&mut events).await else {
        panic!("expected an event")
    };
    assert_eq!(seq, 1);
    assert_eq!(payload.kind, "brand_new_event");
}

#[tokio::test]
async fn a_binary_frame_fails_the_connection() {
    let rex = FakeRex::new();
    let (_control, mut events) = connect(&rex).await;
    rex.emit_binary(b"\x00\x01");
    assert!(matches!(
        next_event(&mut events).await,
        ControlEvent::Closed(CloseCause::Protocol(_))
    ));
}

#[tokio::test]
async fn a_close_fails_pending_requests_with_its_code() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Silent);
    let (control, mut events) = connect(&rex).await;
    let control = Arc::new(control);
    let pending = tokio::spawn({
        let control = control.clone();
        async move { control.call_value("session.list", json!({})).await }
    });
    settle().await;
    rex.close_controls(1001, "keepalive timeout");
    match pending.await.unwrap().unwrap_err() {
        RexError::Closed { code, reason } => {
            assert_eq!(code, 1001);
            assert_eq!(reason, "keepalive timeout");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(
        next_event(&mut events).await,
        ControlEvent::Closed(CloseCause::Closed {
            code: 1001,
            reason: "keepalive timeout".into()
        })
    );
    assert!(control.is_closed());
}

#[tokio::test]
async fn reconnecting_with_the_token_resumes_without_resending_requests() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Silent);
    let (control, mut events) = connect(&rex).await;
    let control = Arc::new(control);
    let in_flight = tokio::spawn({
        let control = control.clone();
        async move {
            control
                .call_value("com.superlogical.terminal.write", json!({}))
                .await
        }
    });
    settle().await;
    rex.drop_controls();
    assert!(matches!(
        next_event(&mut events).await,
        ControlEvent::Closed(CloseCause::Closed { code: 1006, .. })
    ));
    assert!(in_flight.await.unwrap().is_err());

    let mut again = options();
    again.reconnect_token = control.reconnect_token().cloned();
    let (resumed, _events) = ControlConnection::connect(&rex.transport(), again)
        .await
        .unwrap();
    assert!(resumed.info().resumed);
    assert_eq!(rex.hellos()[1]["reconnect_token"], "fake-reconnect-token");
    settle().await;
    assert_eq!(
        rex.requests().len(),
        1,
        "the in-flight write was not resent"
    );
}

#[tokio::test]
async fn an_unknown_token_starts_a_new_client() {
    let rex = FakeRex::new();
    rex.set_welcome(FakeWelcome {
        accept_resume: false,
        ..FakeWelcome::default()
    });
    let (control, _events) = connect(&rex).await;
    let mut again = options();
    again.reconnect_token = control.reconnect_token().cloned();
    let (fresh, _events) = ControlConnection::connect(&rex.transport(), again)
        .await
        .unwrap();
    assert!(!fresh.info().resumed);
}

fn view_json(revision: u64) -> Value {
    json!({
        "revision": revision,
        "session_id": "session:s",
        "label": "work",
        "active_window_id": "window:w",
        "windows": [{
            "window_id": "window:w",
            "label": "main",
            "layers": [{
                "layer_id": "layer:t",
                "kind": "tiled",
                "bounds": [0, 0, 1, 1],
                "layout": {"rect": [0, 0, 1, 1], "block_id": "block:1"},
                "blocks": [{"block_id": "block:1", "creator_name": "com.superlogical.terminal"}]
            }]
        }]
    })
}

#[tokio::test]
async fn typed_methods_send_revision_18_shapes() {
    let rex = FakeRex::new();
    rex.on_request(|method, payload| {
        FakeReply::Ok(match method {
            "session.list" | "session.attach_all" => json!({"sessions": [{"session_id": "session:s", "label": "work"}]}),
            "session.attach" => json!({"client_id": "client:fake", "view": view_json(3)}),
            "session.new_split" => json!({"anchor_id": payload["anchor_id"], "block_ids": ["block:2"], "split_ids": ["split:a"], "revision": 4}),
            "session.resize_pane" => json!({"revision": 5}),
            "session.own_block" => json!({"blocks": [{"block_id": "block:1", "owner": "client:fake"}]}),
            "data.connect" => json!({"ticket": "AAECAwQFBgcICQoLDA0ODw", "expires_in_ms": 60000}),
            "com.superlogical.terminal.resize" => json!({}),
            "com.superlogical.terminal.size" => json!({"columns": 172, "rows": 23, "cell_width_px": 9, "cell_height_px": 17, "owner": "client:app", "desired": [{"client_id": "client:app", "columns": 172, "rows": 23}]}),
            "session.float_block" => json!({"layer_id": "layer:f", "revision": 6}),
            "session.move_block" => json!({"created_split_id": "split:b", "revision": 7}),
            "session.resize_layer" => json!({"revision": 8}),
            "session.set_layer_state" => json!({"revision": 9}),
            "session.set_label" => json!({"revision": 10}),
            "session.set_window_label" => json!({"revision": 11}),
            "session.list_clients" => json!({"clients": [{"client_id": "client:fake", "principal": {"kind": "peer", "transport": "unix", "display": "uid 501"}, "connected_at": "2026-01-01T00:00:00Z"}]}),
            _ => json!({}),
        })
    });
    let (control, _events) = connect(&rex).await;
    let sessions = control.session_list().await.unwrap();
    assert_eq!(sessions[0].label, "work");
    let sessions = control.session_attach_all().await.unwrap();
    assert_eq!(sessions[0].session_id, "session:s");
    let scope = rex
        .requests()
        .into_iter()
        .find(|(method, _)| method == "session.attach_all")
        .unwrap()
        .1;
    assert_eq!(scope["event_scope"], "session");
    assert_eq!(
        control.session_set_label("session:s", "ops").await.unwrap(),
        10
    );
    assert_eq!(
        control
            .session_set_window_label("session:s", "window:w", "editor")
            .await
            .unwrap(),
        11
    );
    let labels: Vec<_> = rex
        .requests()
        .into_iter()
        .filter(|(method, _)| method.starts_with("session.set_"))
        .map(|(_, payload)| payload)
        .collect();
    assert_eq!(
        labels[0],
        json!({"session_id": "session:s", "label": "ops"})
    );
    assert_eq!(
        labels[1],
        json!({"session_id": "session:s", "window_id": "window:w", "label": "editor"})
    );
    assert!(
        control
            .session_set_label("session:s", &"x".repeat(129))
            .await
            .is_err()
    );
    assert!(
        control
            .session_set_label("session:s", "a\u{7}b")
            .await
            .is_err()
    );
    let attached = control.session_attach("session:s").await.unwrap();
    assert_eq!(attached.value.view.revision, 3);
    assert_eq!(attached.value.client_id, "client:fake");
    let split = control
        .session_new_split(&rex_client::methods::NewSplit {
            session_id: "session:s".into(),
            anchor_id: Some("block:1".into()),
            direction: SplitDirection::Horizontal,
            side: Side::After,
            ratio: None,
            layout: rex_client::methods::LayoutSpec::shell_with(
                Some("/work dir"),
                "/bin/bash",
                &["--login", "-i"],
                &[("COLORTERM", "truecolor")],
            ),
            focus: false,
        })
        .await
        .unwrap();
    assert_eq!(split.block_ids.unwrap(), vec!["block:2".to_owned()]);
    let revision = control
        .session_resize_pane(&rex_client::methods::ResizePane {
            session_id: "session:s".into(),
            direction: SplitDirection::Horizontal,
            before_block_id: "block:1".into(),
            after_block_id: "block:2".into(),
            ratio: 0.6,
        })
        .await
        .unwrap();
    assert_eq!(revision, 5);
    let owners = control
        .session_own_block("session:s", &["block:1".into()], OwnMode::Request)
        .await
        .unwrap();
    assert_eq!(owners[0].owner.as_deref(), Some("client:fake"));
    control
        .data_connect_terminal("session:s", "block:1")
        .await
        .unwrap();
    control
        .terminal_resize("session:s", "block:1", 120, 40)
        .await
        .unwrap();
    let size = control.terminal_size("session:s", "block:1").await.unwrap();
    assert_eq!(
        size,
        rex_client::methods::TerminalSize {
            columns: 172,
            rows: 23,
            owner: Some("client:app".into())
        }
    );
    let rect = |x, y, w, h| rex_client::view::Rect { x, y, w, h };
    let floated = control
        .session_float_block("session:s", "block:2", rect(0.1, 0.1, 0.6, 0.5))
        .await
        .unwrap();
    assert_eq!(floated.layer_id.as_deref(), Some("layer:f"));
    let moved = control
        .session_move_block(&rex_client::methods::MoveBlock {
            session_id: "session:s".into(),
            block_id: "block:2".into(),
            anchor_block_id: "block:1".into(),
            direction: Some(SplitDirection::Vertical),
            side: Some(Side::Before),
            ratio: None,
        })
        .await
        .unwrap();
    assert_eq!(moved.revision, 7);
    assert_eq!(
        control
            .session_resize_layer("session:s", "layer:f", rect(0.2, 0.2, 0.5, 0.5))
            .await
            .unwrap(),
        8
    );
    assert_eq!(
        control
            .session_set_layer_state("session:s", "layer:f", LayerState::Minimized, false)
            .await
            .unwrap(),
        9
    );
    let clients = control.session_list_clients("session:s").await.unwrap();
    assert_eq!(clients[0].client_id.as_deref(), Some("client:fake"));

    let requests = rex.requests();
    let find = |name: &str| {
        requests
            .iter()
            .find(|(method, _)| method == name)
            .unwrap()
            .1
            .clone()
    };
    assert_eq!(
        find("session.new_split")["layout"]["block"]["options"],
        json!({"cwd": "/work dir", "shell": "/bin/bash", "args": ["--login", "-i"], "env": {"COLORTERM": "truecolor"}})
    );
    assert_eq!(
        serde_json::to_value(rex_client::methods::LayoutSpec::shell_with(
            None,
            "/bin/sh",
            &[],
            &[]
        ))
        .unwrap()["block"]["options"],
        json!({"shell": "/bin/sh"})
    );
    assert_eq!(
        find("session.new_split")["layout"]["block"]["flavor"],
        "com.superlogical.terminal.shell"
    );
    assert_eq!(find("session.own_block")["mode"], "request");
    assert_eq!(find("data.connect")["subprotocol"], "rex.data.terminal.v1");
    assert_eq!(find("data.connect")["data_ref_id"], "terminal");
    assert_eq!(
        find("session.float_block")["bounds"],
        json!([0.1, 0.1, 0.6, 0.5])
    );
    assert_eq!(
        find("session.move_block"),
        json!({"session_id": "session:s", "block_id": "block:2", "anchor_block_id": "block:1", "direction": "vertical", "side": "before"})
    );
    assert_eq!(
        find("session.resize_layer")["bounds"],
        json!([0.2, 0.2, 0.5, 0.5])
    );
    assert_eq!(
        find("session.set_layer_state"),
        json!({"session_id": "session:s", "layer_id": "layer:f", "state": "minimized"})
    );
    assert_eq!(
        find("com.superlogical.terminal.size"),
        json!({"session_id": "session:s", "block_id": "block:1", "args": {}})
    );
    assert_eq!(
        find("com.superlogical.terminal.resize")["args"],
        json!({"columns": 120, "rows": 40})
    );
    let before = rex.requests().len();
    assert!(
        control
            .session_float_block("session:s", "block:1", rect(0.6, 0.0, 0.5, 0.5))
            .await
            .is_err()
    );
    assert!(
        control
            .session_set_layer_state("session:s", "layer:f", LayerState::Minimized, true)
            .await
            .is_err()
    );
    assert_eq!(rex.requests().len(), before, "invalid calls are not sent");
    assert!(
        control
            .session_resize_pane(&rex_client::methods::ResizePane {
                session_id: "session:s".into(),
                direction: SplitDirection::Horizontal,
                before_block_id: "block:1".into(),
                after_block_id: "block:2".into(),
                ratio: 1.0,
            })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn ordered_writes_wait_for_each_response_and_coalesce() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Silent);
    let (control, _events) = connect(&rex).await;
    let control = Arc::new(control);
    let (writer, _task) = OrderedWriter::spawn(
        control.clone(),
        "session:s".into(),
        "block:1".into(),
        |_| {},
    );
    writer.write("a").unwrap();
    settle().await;
    writer.write("b").unwrap();
    writer.write("c").unwrap();
    settle().await;
    assert_eq!(rex.requests().len(), 1, "second write waits for the first");
    rex.emit_raw(r#"{"type":"response","id":"1","seq":0,"payload":{"bytes_written":1}}"#);
    settle().await;
    let writes: Vec<String> = rex
        .requests()
        .iter()
        .map(|(_, payload)| payload["args"]["data"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(writes, vec!["a", "bc"]);
}

#[tokio::test]
async fn a_failed_write_is_reported_and_not_retried() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::error("not_found", 404));
    let (control, _events) = connect(&rex).await;
    let (errors_tx, mut errors) = tokio::sync::mpsc::unbounded_channel();
    let (writer, _task) = OrderedWriter::spawn(
        Arc::new(control),
        "session:s".into(),
        "block:gone".into(),
        move |error| {
            let _ = errors_tx.send(error);
        },
    );
    writer.write("ls\n").unwrap();
    let error = tokio::time::timeout(Duration::from_secs(2), errors.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(error.code(), Some(&ErrorCode::NotFound));
    settle().await;
    assert_eq!(rex.requests().len(), 1);
}

#[tokio::test]
async fn format_vt_pages_through_blob_read() {
    let rex = FakeRex::new();
    rex.on_request(|method, payload| match method {
        "com.superlogical.terminal.format" if payload["args"].get("max_bytes").is_none() => {
            FakeReply::error("too_large", 413)
        }
        "com.superlogical.terminal.format" => {
            FakeReply::Ok(json!({"content": "AB", "id": 7, "total": 5, "eof": false}))
        }
        "com.superlogical.terminal.blob_read" => match payload["args"]["offset"].as_u64() {
            Some(2) => FakeReply::Ok(json!({"id": 7, "data": "CD", "total": 5, "eof": false})),
            Some(4) => FakeReply::Ok(json!({"id": 7, "data": "E", "total": 5, "eof": true})),
            _ => FakeReply::error("bad_request", 400),
        },
        _ => FakeReply::error("method_not_found", 404),
    });
    let (control, _events) = connect(&rex).await;
    let screen = control
        .terminal_format_vt("session:s", "block:1")
        .await
        .unwrap();
    assert_eq!(screen, "ABCDE");
    let format = &rex.requests()[0].1;
    assert_eq!(format["args"]["format"], "vt");
    assert_eq!(format["args"]["extra_cursor"], true);
}

#[tokio::test]
async fn the_client_pings_on_its_schedule_without_disturbing_requests() {
    let rex = FakeRex::new();
    rex.on_request(|_, _| FakeReply::Ok(json!({"sessions": []})));
    let mut fast = options();
    fast.ping_interval = Duration::from_millis(10);
    let (control, _events) = ControlConnection::connect(&rex.transport(), fast)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(control.session_list().await.unwrap().is_empty());
    assert!(!control.is_closed());
}

#[tokio::test]
async fn moving_windows_preserves_wire_targets_and_both_revisions() {
    let rex = FakeRex::new();
    rex.on_request(|method, payload| match method {
        "session.move_window" => {
            assert_eq!(
                payload,
                &json!({"session_id":"source","window_id":"w","before_window_id":"anchor"})
            );
            FakeReply::Ok(json!({"revision": 8}))
        }
        "session.transfer_window" => {
            assert_eq!(
                payload,
                &json!({"session_id":"source","window_id":"w","to_session_id":"dest","focus":true})
            );
            FakeReply::Ok(json!({"revision":9,"to_revision":3}))
        }
        _ => panic!("unexpected {method}"),
    });
    let (control, _events) = connect(&rex).await;
    assert_eq!(
        control
            .session_move_window("source", "w", Some("anchor"))
            .await
            .unwrap(),
        8
    );
    let moved = control
        .session_transfer_window("source", "w", "dest", None, true)
        .await
        .unwrap();
    assert_eq!((moved.revision, moved.to_revision), (9, 3));
}
