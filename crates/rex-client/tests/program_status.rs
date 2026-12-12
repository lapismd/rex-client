//! Typed process, title and OSC 7501 program status methods and events
//! (RXC-CTRL-013, RXC-CTRL-014), against recorded fixtures and the fake
//! server. See `fixtures/program-status/README.md`.

use rex_client::methods::{EventScope, ProgramStatusRecord, TerminalProcess, TerminalTitle};
use rex_client::protocol::{EventPayload, TerminalEvent};
use rex_client::testkit::{FakeReply, FakeRex, session_event};
use rex_client::{
    ClientInfo, ControlConnection, ControlEvent, ControlOptions, ErrorCode, RexError,
};
use serde_json::{Value, json};

const PROCESS: &str = include_str!("../fixtures/program-status/process.json");
const TITLE: &str = include_str!("../fixtures/program-status/title.json");
const STATUS: &str = include_str!("../fixtures/program-status/program-status.json");
const EVENTS: &str = include_str!("../fixtures/program-status/events.jsonl");

fn recorded_events() -> Vec<TerminalEvent> {
    EVENTS
        .lines()
        .filter_map(|line| {
            let payload: EventPayload = serde_json::from_str(line).unwrap();
            let (_, event) = payload.session_event()?;
            event.block_event()?.terminal_event()
        })
        .collect()
}

#[test]
fn recorded_results_decode() {
    let process: TerminalProcess = serde_json::from_str(PROCESS).unwrap();
    let foreground = process.foreground.unwrap();
    assert_eq!(foreground.name, "zsh");
    assert_eq!(foreground.argv0.as_deref(), Some("-zsh"));
    assert_eq!(process.child.unwrap().name, "login");
    assert_eq!(process.ancestors.len(), 1);
    assert!(process.last_exit.is_none());

    let title: TerminalTitle = serde_json::from_str(TITLE).unwrap();
    assert_eq!(title.owner.unwrap().name, "zsh");

    let records: Value = serde_json::from_str(STATUS).unwrap();
    let records: Vec<ProgramStatusRecord> =
        serde_json::from_value(records["records"].clone()).unwrap();
    assert_eq!(records[0].id, None);
    assert_eq!(records[0].kind.as_deref(), Some("permission"));
    assert_eq!(records[0].progress, Some(40));
    assert_eq!(records[1].id.as_deref(), Some("build/test"));
    assert_eq!(records[1].app, None);
    assert_eq!(records[1].effective_app.as_deref(), Some("claude-code"));
}

#[test]
fn recorded_block_events_decode_in_order() {
    let events = recorded_events();
    assert_eq!(events.len(), 25);
    let TerminalEvent::ProcessChanged {
        generation,
        foreground,
        ancestors,
    } = &events[1]
    else {
        panic!("{:?}", events[1])
    };
    assert_eq!(*generation, 3);
    assert_eq!(foreground.as_ref().unwrap().name, "sh");
    assert_eq!(ancestors[0].name, "zsh");
    let TerminalEvent::ProgramStatusChanged { id, record, reason } = &events[6] else {
        panic!("{:?}", events[6])
    };
    assert_eq!((id.as_str(), reason.as_str()), ("", "report"));
    assert_eq!(record.kind.as_deref(), Some("question"));
    // Program text arrives as plain text and stays that way.
    assert_eq!(record.msg.as_deref(), Some("<b>Pick one</b>"));
    assert_eq!(
        events[7],
        TerminalEvent::ProgramStatusRemoved {
            ids: vec!["build/test".into()],
            reason: "clear".into()
        }
    );
    assert!(
        matches!(&events[0], TerminalEvent::TitleChanged(title) if title.title.contains("emit.sh"))
    );
}

#[test]
fn foreign_unknown_and_malformed_block_events_are_skipped() {
    let block = |creator: &str, name: &str, payload: Value| {
        let payload: EventPayload = serde_json::from_value(session_event(
            "session:s",
            "block_event",
            json!({"block_id": "block:1", "creator_name": creator, "name": name, "payload": payload}),
        ))
        .unwrap();
        let (_, event) = payload.session_event().unwrap();
        event.block_event().unwrap().terminal_event()
    };
    let terminal = "com.superlogical.terminal";
    assert!(block("com.example.other", "title_changed", json!({"title": "x"})).is_none());
    assert!(block(terminal, "bell", json!({})).is_none());
    assert!(block(terminal, "program_status_changed", json!({"id": 3})).is_none());
    assert!(
        block(
            terminal,
            "program_status_removed",
            json!({"reason": "clear"})
        )
        .is_none()
    );
    // Unknown fields are ignored; null ancestors read as none.
    assert_eq!(
        block(
            terminal,
            "process_changed",
            json!({"generation": 2, "foreground": null, "ancestors": null, "future": 1})
        ),
        Some(TerminalEvent::ProcessChanged {
            generation: 2,
            foreground: None,
            ancestors: vec![]
        })
    );
    assert!(matches!(
        block(terminal, "child_exited", json!({"exit_code": -1, "error": "signal: killed"})),
        Some(TerminalEvent::ChildExited(exit)) if exit.exit_code == -1
    ));
}

async fn connect(
    fake: &FakeRex,
) -> (
    ControlConnection,
    tokio::sync::mpsc::UnboundedReceiver<ControlEvent>,
) {
    ControlConnection::connect(
        &fake.transport(),
        ControlOptions::new(ClientInfo::app("test", "0")),
    )
    .await
    .unwrap()
}

#[tokio::test]
async fn block_methods_send_short_names_and_keep_the_response_seq() {
    let fake = FakeRex::new();
    fake.on_request(
        |method, payload| match (method, payload["method"].as_str()) {
            ("block.method", Some("process")) => FakeReply::WithEvents {
                before: vec![session_event("session:s", "block_event", json!({}))],
                after: vec![],
                reply: Box::new(FakeReply::Ok(serde_json::from_str(PROCESS).unwrap())),
            },
            ("block.method", Some("program_status")) => {
                FakeReply::Ok(serde_json::from_str(STATUS).unwrap())
            }
            ("block.method", Some("title")) => FakeReply::Ok(serde_json::from_str(TITLE).unwrap()),
            ("session.attach_all", _) => FakeReply::Ok(json!({"sessions": []})),
            _ => FakeReply::error("method_not_found", 404),
        },
    );
    let (control, _events) = connect(&fake).await;
    let process = control
        .terminal_process("session:s", "block:1")
        .await
        .unwrap();
    assert_eq!(process.seq, 1);
    assert!(process.covers(1) && !process.covers(2));
    assert_eq!(process.value.foreground.unwrap().name, "zsh");
    let status = control
        .terminal_program_status("session:s", "block:1")
        .await
        .unwrap();
    assert_eq!(status.value.len(), 2);
    let title = control
        .terminal_title("session:s", "block:1")
        .await
        .unwrap();
    assert_eq!(title.value.title, "user@host:~");
    control
        .session_attach_all_scoped(EventScope::All)
        .await
        .unwrap();
    control.session_attach_all().await.unwrap();

    let requests = fake.requests();
    assert_eq!(
        requests[0],
        (
            "block.method".to_owned(),
            json!({"session_id": "session:s", "block_id": "block:1", "method": "process", "args": {}})
        )
    );
    assert_eq!(requests[1].1["method"], "program_status");
    assert_eq!(requests[2].1["method"], "title");
    assert_eq!(requests[3].1, json!({"event_scope": "all"}));
    assert_eq!(requests[4].1, json!({"event_scope": "session"}));
}

#[tokio::test]
async fn an_older_server_without_the_methods_reports_method_not_found() {
    let fake = FakeRex::new();
    fake.on_request(|_, _| FakeReply::error("method_not_found", 404));
    let (control, _events) = connect(&fake).await;
    let error = control
        .terminal_program_status("session:s", "block:1")
        .await
        .unwrap_err();
    assert!(
        matches!(error, RexError::Server(ref server) if server.code == ErrorCode::MethodNotFound)
    );
}
