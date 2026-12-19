use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use rex_client::testkit::{FakeReply, FakeRex};
use rex_client::{ClientInfo, server::TailscaleState};
use rex_server_admin::{EnrollmentAction, EnrollmentError, LocalServerAdmin, StopError, StopMode};
use serde_json::{Value, json};

struct Fixture {
    directory: PathBuf,
    server: FakeRex,
    listener: tokio::task::JoinHandle<()>,
    socket: PathBuf,
    uid: u32,
}

impl Fixture {
    async fn new(name: &str) -> Self {
        let directory = PathBuf::from(format!("/tmp/rxa-{name}-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let uid = fs::metadata(&directory).unwrap().uid();
        let socket = directory.join("rex.sock");
        let server = FakeRex::new();
        let listener = server.serve_unix(&socket).await.unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            directory,
            server,
            listener,
            socket,
            uid,
        }
    }

    async fn run(
        &self,
        action: EnrollmentAction,
    ) -> Result<rex_server_admin::Enrollment, EnrollmentError> {
        let is_fixture = |pid| pid == std::process::id();
        let admin = LocalServerAdmin::new(&self.socket, self.uid, &is_fixture);
        admin.run(client(), action).await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.listener.abort();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn client() -> ClientInfo {
    ClientInfo::app("rex-enrollment-tests", "0.1.0")
}

fn tailscale(state: &str, link: Option<&str>) -> Value {
    json!({"tailscale": {"state": state, "allow_tailnet_members": false, "auth_url": link}})
}

#[tokio::test]
async fn stops_only_the_confirmed_instance_on_the_verified_connection() {
    let fixture = Fixture::new("stop").await;
    fixture.server.on_request(|method, args| match method {
        "server.status" => FakeReply::Ok(json!({"instance_id": "observed"})),
        "server.stop" => {
            assert_eq!(*args, json!({"if_idle": true}));
            FakeReply::Ok(json!({}))
        }
        _ => panic!("unexpected method {method}"),
    });
    let verified = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|pid| {
        pid == std::process::id()
    });
    verified
        .stop(client(), "observed", StopMode::IdleOnly, || true)
        .await
        .unwrap();
    assert_eq!(fixture.server.hellos().len(), 1);
    assert_eq!(fixture.server.requests().len(), 2);
}

#[tokio::test]
async fn refuses_an_instance_replacement_a_lost_admission_and_an_unverified_peer() {
    let fixture = Fixture::new("stop-refused").await;
    fixture.server.on_request(|method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(json!({"instance_id": "replacement"}))
    });
    let rejected = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|_| false);
    assert_eq!(
        rejected
            .stop(client(), "old", StopMode::Confirmed, || true)
            .await,
        Err(StopError::AccessDenied)
    );
    assert!(fixture.server.hellos().is_empty());
    let verified = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|pid| {
        pid == std::process::id()
    });
    assert_eq!(
        verified
            .stop(client(), "old", StopMode::Confirmed, || true)
            .await,
        Err(StopError::InstanceChanged)
    );
    assert_eq!(
        verified
            .stop(client(), "replacement", StopMode::Confirmed, || false)
            .await,
        Err(StopError::AccessDenied)
    );
    assert_eq!(fixture.server.requests().len(), 2);
}

#[tokio::test]
async fn idle_stop_reports_busy_without_falling_back_to_confirmed_stop() {
    let fixture = Fixture::new("stop-busy").await;
    fixture.server.on_request(|method, args| match method {
        "server.status" => FakeReply::Ok(json!({"instance_id": "observed"})),
        "server.stop" if args["if_idle"] == true => FakeReply::error("conflict", 409),
        "server.stop" if args["if_idle"] == false => FakeReply::Ok(json!({})),
        _ => panic!("unexpected request {method}"),
    });
    let verified = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|pid| {
        pid == std::process::id()
    });
    assert_eq!(
        verified
            .stop(client(), "observed", StopMode::IdleOnly, || true)
            .await,
        Err(StopError::Busy)
    );
    assert_eq!(fixture.server.requests().len(), 2);
    verified
        .stop(client(), "observed", StopMode::Confirmed, || true)
        .await
        .unwrap();
    assert_eq!(fixture.server.requests().len(), 4);
}

#[tokio::test]
#[ignore = "stops a disposable Rex process started for this test"]
async fn live_stop_acknowledges_only_the_disposable_rex_instance() {
    let socket = PathBuf::from(std::env::var_os("REX_STOP_TEST_SOCKET").unwrap());
    let pid: u32 = std::env::var("REX_STOP_TEST_PID").unwrap().parse().unwrap();
    let instance = std::env::var("REX_STOP_TEST_INSTANCE").unwrap();
    let uid = fs::metadata(&socket).unwrap().uid();
    let matches_pid = |observed| observed == pid;
    let admin = LocalServerAdmin::new(&socket, uid, &matches_pid);
    assert_eq!(
        admin
            .stop(client(), "unconfirmed", StopMode::Confirmed, || true)
            .await,
        Err(StopError::InstanceChanged)
    );
    admin
        .stop(client(), &instance, StopMode::IdleOnly, || true)
        .await
        .unwrap();
}

#[tokio::test]
async fn first_sign_in_enables_owner_only_and_polls_without_attaching() {
    let fixture = Fixture::new("start").await;
    let mut enabled = false;
    fixture.server.on_request(move |method, args| match method {
        "server.status" if enabled => FakeReply::Ok(tailscale(
            "needs_login",
            Some("https://login.example.invalid/disposable-secret"),
        )),
        "server.status" => FakeReply::Ok(tailscale("disabled", None)),
        "server.tailscale.enable" => {
            assert_eq!(*args, json!({"allow_tailnet_members": false}));
            enabled = true;
            FakeReply::Ok(tailscale("starting", None))
        }
        _ => panic!("unexpected method {method}"),
    });
    let starting = fixture.run(EnrollmentAction::BeginSignIn).await.unwrap();
    assert_eq!(
        starting.tailscale.unwrap().status.state,
        TailscaleState::Starting
    );
    let polled = fixture.run(EnrollmentAction::Status).await.unwrap();
    assert!(!format!("{polled:?}").contains("disposable-secret"));
    let state = polled.tailscale.unwrap();
    assert_eq!(state.status.state, TailscaleState::NeedsLogin);
    assert_eq!(
        state.sign_in_url(),
        Some("https://login.example.invalid/disposable-secret")
    );
    fixture.run(EnrollmentAction::BeginSignIn).await.unwrap();
    assert_eq!(
        fixture
            .server
            .requests()
            .iter()
            .map(|(method, _)| method.as_str())
            .collect::<Vec<_>>(),
        [
            "server.status",
            "server.tailscale.enable",
            "server.status",
            "server.status"
        ]
    );
}

#[tokio::test]
async fn sign_out_on_a_disabled_server_preserves_existing_enrollment() {
    let fixture = Fixture::new("disabled").await;
    fixture.server.on_request(|method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(tailscale("disabled", None))
    });
    assert_eq!(
        fixture.run(EnrollmentAction::SignOut).await.unwrap_err(),
        EnrollmentError::SignOutWhileDisabled
    );
    fixture.run(EnrollmentAction::Disable).await.unwrap();
    assert_eq!(fixture.server.requests().len(), 2);
}

#[tokio::test]
async fn rejects_an_unverified_peer_before_sending_any_method() {
    let fixture = Fixture::new("peer").await;
    let rejected = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|_| false);
    assert_eq!(
        rejected
            .run(client(), EnrollmentAction::BeginSignIn)
            .await
            .unwrap_err(),
        EnrollmentError::AccessDenied
    );
    assert!(fixture.server.hellos().is_empty());
    assert!(fixture.server.requests().is_empty());
}

#[tokio::test]
async fn verifies_the_connected_socket_after_ownership_and_before_protocol_traffic() {
    let fixture = Fixture::new("socket-verifier").await;
    fixture.server.on_request(|method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(tailscale("disabled", None))
    });
    let wrong_owner = LocalServerAdmin::new_with_socket_verifier(
        &fixture.socket,
        fixture.uid.wrapping_add(1),
        &|_| panic!("unowned socket reached the verifier"),
    );
    assert_eq!(
        wrong_owner
            .run(client(), EnrollmentAction::Status)
            .await
            .unwrap_err(),
        EnrollmentError::AccessDenied
    );

    let denied =
        LocalServerAdmin::new_with_socket_verifier(&fixture.socket, fixture.uid, &|_| false);
    assert_eq!(
        denied
            .run(client(), EnrollmentAction::Status)
            .await
            .unwrap_err(),
        EnrollmentError::AccessDenied
    );
    assert!(fixture.server.hellos().is_empty());
    assert!(fixture.server.requests().is_empty());

    let verify = |stream: &tokio::net::UnixStream| {
        assert_eq!(stream.peer_cred().unwrap().uid(), fixture.uid);
        stream.peer_addr().unwrap().as_pathname() == Some(fixture.socket.as_path())
    };
    let enrolled =
        LocalServerAdmin::new_with_socket_verifier(&fixture.socket, fixture.uid, &verify);
    enrolled
        .run(client(), EnrollmentAction::Status)
        .await
        .unwrap();
    assert_eq!(fixture.server.hellos().len(), 1);
    assert_eq!(fixture.server.requests().len(), 1);
}

#[tokio::test]
async fn login_disable_and_sign_out_use_distinct_methods() {
    let fixture = Fixture::new("actions").await;
    let mut methods = [
        ("server.status", "needs_login"),
        ("server.tailscale.login", "starting"),
        ("server.status", "needs_machine_approval"),
        ("server.status", "running"),
        ("server.tailscale.disable", "disabled"),
        ("server.status", "running"),
        ("server.tailscale.logout", "disabled"),
    ]
    .into_iter();
    fixture.server.on_request(move |method, args| {
        let (expected, returned_state) = methods.next().expect("unexpected request");
        assert_eq!(method, expected);
        assert_eq!(*args, json!({}));
        FakeReply::Ok(tailscale(returned_state, None))
    });

    for (action, expected) in [
        (EnrollmentAction::BeginSignIn, TailscaleState::Starting),
        (
            EnrollmentAction::BeginSignIn,
            TailscaleState::NeedsMachineApproval,
        ),
        (EnrollmentAction::Disable, TailscaleState::Disabled),
        (EnrollmentAction::SignOut, TailscaleState::Disabled),
    ] {
        let result = fixture.run(action).await.unwrap().tailscale.unwrap();
        assert_eq!(result.status.state, expected);
        assert!(result.sign_in_url().is_none());
    }
    assert_eq!(fixture.server.requests().len(), 7);
}

#[tokio::test]
async fn missing_or_unknown_tailscale_state_blocks_mutation() {
    let fixture = Fixture::new("unsupported").await;
    fixture.server.on_request(|method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(json!({}))
    });
    assert!(
        fixture
            .run(EnrollmentAction::Status)
            .await
            .unwrap()
            .tailscale
            .is_none()
    );
    assert_eq!(
        fixture
            .run(EnrollmentAction::BeginSignIn)
            .await
            .unwrap_err(),
        EnrollmentError::Unsupported
    );

    fixture.server.on_request(|method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(tailscale(
            "future_state",
            Some("https://example.invalid/ignore"),
        ))
    });
    let result = fixture
        .run(EnrollmentAction::Status)
        .await
        .unwrap()
        .tailscale
        .unwrap();
    assert_eq!(result.status.state, TailscaleState::Unknown);
    assert!(result.sign_in_url().is_none());
    assert_eq!(
        fixture.run(EnrollmentAction::Disable).await.unwrap_err(),
        EnrollmentError::UnknownState
    );
}

#[tokio::test]
async fn enrollment_rejection_omits_the_server_error_message() {
    let fixture = Fixture::new("denied").await;
    fixture.server.on_request(|method, _| match method {
        "server.status" => FakeReply::Ok(tailscale("disabled", None)),
        "server.tailscale.enable" => FakeReply::Error {
            code: "forbidden".into(),
            message: "internal account or sign-in detail".into(),
            status: 403,
        },
        _ => panic!("unexpected method {method}"),
    });
    let error = fixture
        .run(EnrollmentAction::BeginSignIn)
        .await
        .unwrap_err();
    assert_eq!(error, EnrollmentError::AccessDenied);
    assert!(!error.to_string().contains("internal"));
}

#[tokio::test]
async fn runtime_information_requires_the_verified_peer() {
    let fixture = Fixture::new("runtime").await;
    fixture.server.on_request(|method, _| match method {
        "server.status" => {
            FakeReply::Ok(json!({"pid": 41, "instance_id": "verified", "session_count": 2}))
        }
        "server.version" => FakeReply::Ok(json!({"rex_version": "test"})),
        _ => panic!("unexpected method {method}"),
    });
    let rejected = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|_| false);
    assert!(rejected.read_info(client()).await.is_err());
    assert!(fixture.server.hellos().is_empty());
    let verified = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|pid| {
        pid == std::process::id()
    });
    let info = verified.read_info(client()).await.unwrap();
    assert_eq!(info.status.server.instance_id, "verified");
    assert_eq!(info.version.unwrap().rex_version, "test");
    assert_eq!(fixture.server.hellos().len(), 1);
    assert_eq!(fixture.server.requests().len(), 2);
}

#[test]
fn sign_in_options_validate_before_connection() {
    use rex_server_admin::TailscaleOptions;
    for hostname in ["", "-rex", "rex-", "a.b", " host", "r_ex", &"a".repeat(64)] {
        assert!(TailscaleOptions::new(Some(hostname), &[], None, false).is_err());
    }
    for url in [
        "",
        "http://control.example",
        "https://a.example/path",
        "https://a.example//",
        "https://a.example?q",
        "https://a.example#f",
        "https://a.example\\@b.example",
        "https://user:secret@a.example",
        "https://localhost",
        "https://127.0.0.1",
        "https://a.example:0",
        "https://a.example:65536",
        "https://a.example:-1",
        "https://a.example:443\n",
        "https://a..example",
        "https://a.0x7f",
        "https://a.example:443:443",
    ] {
        assert!(
            TailscaleOptions::new(None, &[], Some(url), false).is_err(),
            "{url}"
        );
    }
    for tag in [
        "tag:",
        "rex",
        "tag:1",
        "tag:-host",
        "tag:host_x",
        "tag:host,tag:t",
        "tag:host\n",
    ] {
        assert!(TailscaleOptions::new(None, &[tag.to_owned()], None, true).is_err());
    }
    assert!(TailscaleOptions::new(None, &["tag:rex".into()], None, false).is_err());
    assert!(TailscaleOptions::new(None, &[], None, true).is_err());
    assert!(
        TailscaleOptions::new(None, &["tag:rex".into(), "tag:REX".into()], None, true).is_err()
    );
}

#[tokio::test]
async fn sign_in_options_apply_only_to_disabled_nodes() {
    use rex_server_admin::TailscaleOptions;
    let fixture = Fixture::new("options").await;
    let admin = LocalServerAdmin::new(&fixture.socket, fixture.uid, &|pid| {
        pid == std::process::id()
    });
    let control = "https://control.example:8443";
    let opts = TailscaleOptions::new(
        Some("rex-notes"),
        &["tag:rex".into(), "tag:work".into()],
        Some("https://control.example:8443/"),
        true,
    )
    .unwrap();
    fixture.server.on_request(move |method, args| match method {
        "server.status" => FakeReply::Ok(tailscale("disabled", None)),
        "server.tailscale.enable" => {
            assert_eq!(*args, json!({"hostname":"rex-notes","advertise_tags":["tag:rex","tag:work"],"control_url":control,"allow_tailnet_members":true}));
            FakeReply::Ok(tailscale("starting", None))
        }
        _ => panic!("unexpected method {method}"),
    });
    admin.begin_sign_in(client(), &opts).await.unwrap();
    fixture.server.on_request(move |method, _| {
        assert_eq!(method, "server.status");
        FakeReply::Ok(json!({"tailscale":{"state":"needs_login","allow_tailnet_members":true,"auth_url":"https://control.example:8443/register/test","control_url":control}}))
    });
    assert_eq!(
        admin.begin_sign_in(client(), &opts).await.unwrap_err(),
        EnrollmentError::Conflict
    );
    let changed = TailscaleOptions::new(None, &[], Some("https://other.example"), false).unwrap();
    assert_eq!(
        admin.begin_sign_in(client(), &changed).await.unwrap_err(),
        EnrollmentError::Conflict
    );
    let resumed = TailscaleOptions::new(None, &[], Some(control), false).unwrap();
    let node = admin
        .begin_sign_in(client(), &resumed)
        .await
        .unwrap()
        .tailscale
        .unwrap();
    assert_eq!(node.control_url(), Some(control));
    assert!(node.sign_in_url().is_some());
    assert!(!format!("{node:?}").contains("control.example"));
}
