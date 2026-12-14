use rex_client::server::{HttpsState, TailscaleState, TailscaleStatus, read_server_info};
use rex_client::testkit::{FakeReply, FakeRex, FakeWelcome};
use rex_client::{ClientInfo, ErrorCode, RexError, UnixTransport};
use serde_json::json;

fn client() -> ClientInfo {
    ClientInfo::app("rex-client-server-tests", "0.1.0")
}

#[tokio::test]
async fn server_info_reads_only_status_and_version() {
    let server = FakeRex::new();
    server.set_welcome(FakeWelcome {
        api_revision: 31,
        ..Default::default()
    });
    server.on_request(|method, args| {
        assert_eq!(*args, json!({}));
        match method {
            "server.status" => FakeReply::Ok(json!({
                "pid": 42,
                "instance_id": "instance:example",
                "session_count": 2,
                "started_at": "2026-12-10T18:00:00Z",
                "api_revision": 31,
                "tailscale": {
                    "state": "running",
                    "allow_tailnet_members": false,
                    "auth_url": "https://login.example.invalid/private-fixture",
                    "https": {
                        "state": "available",
                        "url": "https://rex.example.invalid"
                    }
                }
            })),
            "server.version" => FakeReply::Ok(json!({
                "rex_version": "1.0.1",
                "api_revision": 31,
                "platform": "darwin_arm64"
            })),
            _ => panic!("unexpected method {method}"),
        }
    });

    let info = read_server_info(&server.transport(), client())
        .await
        .unwrap();
    assert_eq!(info.negotiated_revision, 22);
    assert_eq!(info.status.server.session_count, 2);
    assert_eq!(
        info.status.started_at.as_deref(),
        Some("2026-12-10T18:00:00Z")
    );
    assert!(!format!("{info:?}").contains("private-fixture"));
    let tailscale = info.status.tailscale.unwrap();
    assert_eq!(tailscale.state, TailscaleState::Running);
    assert!(!tailscale.allow_tailnet_members);
    assert!(!tailscale.https_failed);
    let https = tailscale.https.unwrap();
    assert_eq!(https.state, HttpsState::Available);
    assert_eq!(https.address(), Some("https://rex.example.invalid"));
    let version = info.version.unwrap();
    assert_eq!(version.rex_version, "1.0.1");
    assert_eq!(version.api_revision, 31);
    assert_eq!(
        server
            .requests()
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>(),
        ["server.status", "server.version"]
    );
}

#[tokio::test]
async fn server_info_distinguishes_older_servers_and_disabled_tailscale() {
    for tailscale in [
        None,
        Some(json!({"state": "disabled", "allow_tailnet_members": false})),
    ] {
        let server = FakeRex::new();
        server.set_welcome(FakeWelcome {
            api_revision: 18,
            ..Default::default()
        });
        let supported = tailscale.is_some();
        server.on_request(move |method, _| match method {
            "server.status" => {
                let mut status = json!({
                    "pid": 42,
                    "instance_id": "instance:example",
                    "session_count": 0
                });
                if let Some(tailscale) = &tailscale {
                    status["tailscale"] = tailscale.clone();
                }
                FakeReply::Ok(status)
            }
            "server.version" => FakeReply::error("method_not_found", 404),
            _ => panic!("unexpected method {method}"),
        });
        let info = read_server_info(&server.transport(), client())
            .await
            .unwrap();
        assert_eq!(info.negotiated_revision, 18);
        assert!(info.version.is_none());
        assert!(info.status.started_at.is_none());
        if supported {
            let tailscale = info.status.tailscale.unwrap();
            assert_eq!(tailscale.state, TailscaleState::Disabled);
            assert!(tailscale.https.is_none());
        } else {
            assert!(info.status.tailscale.is_none());
        }
    }
}

#[test]
fn tailscale_address_requires_readiness_and_listener_errors_stay_private() {
    for (state, url, expected) in [
        (
            "pending",
            Some("https://rex.example.invalid"),
            HttpsState::Pending,
        ),
        (
            "future",
            Some("https://rex.example.invalid"),
            HttpsState::Unknown,
        ),
        ("available", None, HttpsState::Available),
        ("available", Some(""), HttpsState::Available),
    ] {
        let status: TailscaleStatus = serde_json::from_value(json!({
            "state": "future",
            "allow_tailnet_members": false,
            "error": "private-listener-error-fixture",
            "https": { "state": state, "url": url }
        }))
        .unwrap();
        assert_eq!(status.state, TailscaleState::Unknown);
        assert!(status.https_failed);
        assert!(!format!("{status:?}").contains("private-listener-error-fixture"));
        let https = status.https.unwrap();
        assert_eq!(https.state, expected);
        assert!(https.address().is_none());
    }
}

#[tokio::test]
async fn server_info_preserves_connection_and_version_errors() {
    let missing = std::env::temp_dir()
        .join(format!("rex-client-missing-server-{}", std::process::id()))
        .join("server.sock");
    assert!(matches!(
        read_server_info(&UnixTransport::new(missing), client()).await,
        Err(RexError::Io(_))
    ));

    let server = FakeRex::new();
    server.on_request(|method, _| match method {
        "server.status" => FakeReply::Ok(json!({
            "pid": 42, "instance_id": "instance:example", "session_count": 0
        })),
        "server.version" => FakeReply::error("refused", 403),
        _ => panic!("unexpected method {method}"),
    });
    let error = read_server_info(&server.transport(), client())
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(&ErrorCode::Refused));
}
