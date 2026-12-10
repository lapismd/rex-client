//! The Unix-socket transport against the fake Rex Server on a real socket.

use rex_client::testkit::{FakeReply, FakeRex};
use rex_client::{ClientInfo, ControlConnection, ControlOptions, UnixTransport};
use serde_json::json;

#[tokio::test]
async fn control_works_over_a_unix_socket() {
    let dir = std::env::temp_dir().join(format!("rex-client-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("server.sock");
    let _ = std::fs::remove_file(&path);
    let rex = FakeRex::new();
    rex.on_request(|method, _| match method {
        "session.list" => {
            FakeReply::Ok(json!({"sessions": [{"session_id": "session:u", "label": "unix"}]}))
        }
        _ => FakeReply::error("method_not_found", 404),
    });
    let server = rex.serve_unix(&path).await.unwrap();
    let transport = UnixTransport::new(&path);
    let (control, _events) = ControlConnection::connect(
        &transport,
        ControlOptions::new(ClientInfo::app("rex-client-tests", "0.1.0")),
    )
    .await
    .unwrap();
    assert_eq!(control.session_list().await.unwrap()[0].label, "unix");
    control.close().await;
    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn a_missing_socket_is_an_io_error() {
    let transport = UnixTransport::new("/nonexistent/rex/server.sock");
    let error = ControlConnection::connect(
        &transport,
        ControlOptions::new(ClientInfo::app("rex-client-tests", "0.1.0")),
    )
    .await
    .unwrap_err();
    assert!(matches!(error, rex_client::RexError::Io(_)), "{error:?}");
}
