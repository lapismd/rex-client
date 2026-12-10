//! A fake Rex Server reached through a forwarded Unix socket, as
//! `ssh -L local.sock:remote.sock` provides, with the owner-only socket
//! policy (RXC-TRN-003, RXC-TRN-005).

use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rex_client::testkit::{FakeReply, FakeRex, UnixForward};
use rex_client::{
    ClientInfo, ControlConnection, ControlOptions, RexError, SocketPolicy, UnixTransport,
};
use serde_json::json;

/// A private directory holding the fake's own socket and a forwarded one.
struct Fixture {
    dir: PathBuf,
    rex: FakeRex,
    server: tokio::task::JoinHandle<()>,
    forward: UnixForward,
    uid: u32,
}

impl Fixture {
    async fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("rxc-fwd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let uid = std::fs::metadata(&dir).unwrap().uid();
        let rex = FakeRex::new();
        rex.on_request(|method, _| match method {
            "session.list" => {
                FakeReply::Ok(json!({"sessions": [{"session_id": "session:r", "label": "remote"}]}))
            }
            _ => FakeReply::error("method_not_found", 404),
        });
        let server = rex.serve_unix(&dir.join("remote.sock")).await.unwrap();
        let forward = UnixForward::start(&dir.join("local.sock"), &dir.join("remote.sock"))
            .await
            .unwrap();
        Self {
            dir,
            rex,
            server,
            forward,
            uid,
        }
    }

    fn local(&self) -> PathBuf {
        self.dir.join("local.sock")
    }

    fn transport(&self, path: &Path, policy: SocketPolicy) -> UnixTransport {
        UnixTransport::new(path).with_policy(policy)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.forward.close();
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn options() -> ControlOptions {
    ControlOptions::new(ClientInfo::app("rex-client-tests", "0.1.0"))
}

async fn connect(transport: &UnixTransport) -> Result<ControlConnection, RexError> {
    ControlConnection::connect(transport, options())
        .await
        .map(|(control, _events)| control)
}

fn denied(result: Result<ControlConnection, RexError>) {
    match result {
        Err(RexError::Io(error)) => {
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}")
        }
        Err(other) => panic!("expected a permission error, got {other:?}"),
        Ok(_) => panic!("expected a permission error, got a connection"),
    }
}

#[tokio::test]
async fn control_works_through_a_forwarded_socket_owned_by_us() {
    let fixture = Fixture::new("ok").await;
    let transport = fixture.transport(&fixture.local(), SocketPolicy::OwnedBy(fixture.uid));
    assert_eq!(transport.policy(), SocketPolicy::OwnedBy(fixture.uid));
    let control = connect(&transport).await.unwrap();
    assert_eq!(control.session_list().await.unwrap()[0].label, "remote");
    control.close().await;
    assert_eq!(fixture.rex.hellos().len(), 1);
}

#[tokio::test]
async fn a_socket_reachable_by_others_is_refused_before_connecting() {
    let fixture = Fixture::new("mode").await;
    std::fs::set_permissions(fixture.local(), std::fs::Permissions::from_mode(0o660)).unwrap();
    denied(connect(&fixture.transport(&fixture.local(), SocketPolicy::OwnedBy(fixture.uid))).await);
    assert!(fixture.rex.hellos().is_empty());
}

#[tokio::test]
async fn a_socket_owned_by_another_user_is_refused() {
    let fixture = Fixture::new("owner").await;
    let other = fixture.uid.wrapping_add(1);
    denied(connect(&fixture.transport(&fixture.local(), SocketPolicy::OwnedBy(other))).await);
    assert!(fixture.rex.hellos().is_empty());
}

#[tokio::test]
async fn a_symlink_to_the_socket_is_refused() {
    let fixture = Fixture::new("link").await;
    let link = fixture.dir.join("link.sock");
    std::os::unix::fs::symlink(fixture.local(), &link).unwrap();
    denied(connect(&fixture.transport(&link, SocketPolicy::OwnedBy(fixture.uid))).await);
    assert!(fixture.rex.hellos().is_empty());
}

#[tokio::test]
async fn a_shared_directory_is_refused() {
    let fixture = Fixture::new("dir").await;
    std::fs::set_permissions(&fixture.dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    denied(connect(&fixture.transport(&fixture.local(), SocketPolicy::OwnedBy(fixture.uid))).await);
    assert!(fixture.rex.hellos().is_empty());
}

#[tokio::test]
async fn a_regular_file_is_refused() {
    let fixture = Fixture::new("file").await;
    let file = fixture.dir.join("file.sock");
    std::fs::write(&file, b"").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    denied(connect(&fixture.transport(&file, SocketPolicy::OwnedBy(fixture.uid))).await);
}

#[tokio::test]
async fn the_default_policy_does_not_check_ownership() {
    let fixture = Fixture::new("any").await;
    std::fs::set_permissions(fixture.local(), std::fs::Permissions::from_mode(0o666)).unwrap();
    let transport = UnixTransport::new(fixture.local());
    assert_eq!(transport.policy(), SocketPolicy::Any);
    connect(&transport).await.unwrap().close().await;
}

#[tokio::test]
async fn a_restarted_forward_is_checked_again() {
    let fixture = Fixture::new("restart").await;
    let transport = fixture.transport(&fixture.local(), SocketPolicy::OwnedBy(fixture.uid));
    connect(&transport).await.unwrap().close().await;

    fixture.forward.close();
    let error = connect(&transport).await.expect_err("the tunnel is down");
    assert!(matches!(error, RexError::Io(_)), "{error:?}");

    let restarted = UnixForward::start(&fixture.local(), &fixture.dir.join("remote.sock"))
        .await
        .unwrap();
    connect(&transport).await.unwrap().close().await;

    std::fs::set_permissions(restarted.path(), std::fs::Permissions::from_mode(0o666)).unwrap();
    denied(connect(&transport).await);
    assert_eq!(fixture.rex.hellos().len(), 2);
}
