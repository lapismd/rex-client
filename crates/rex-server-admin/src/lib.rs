//! Native-host primitives for local Rex administration.

#![forbid(unsafe_code)]

mod lifecycle;

pub use lifecycle::{StopError, StopMode};

use std::{fmt, io, path::Path, time::Duration};

use rex_client::server::{TailscaleState, TailscaleStatus};
use rex_client::transport::{BoxedIo, OpenFuture};
use rex_client::{
    ClientInfo, ControlConnection, ControlOptions, ErrorCode, RexError, RexTransport, SocketPolicy,
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::UnixStream;

/// A host must verify the Rex process identified by the kernel before it can
/// read sensitive state or administer the server on this socket.
pub struct LocalServerAdmin<'a> {
    socket: VerifiedSocket<'a>,
}

impl<'a> LocalServerAdmin<'a> {
    /// The native host supplies the local account UID and verifies the peer
    /// PID against its trusted Rex process. A socket path alone is not proof.
    pub fn new(
        path: &'a Path,
        uid: u32,
        verify_peer: &'a (dyn Fn(u32) -> bool + Send + Sync),
    ) -> Self {
        Self {
            socket: VerifiedSocket {
                path,
                uid,
                verifier: PeerVerifier::Process(verify_peer),
            },
        }
    }

    /// Use the connected socket to verify the kernel's peer identity, for
    /// example by checking its audit token on macOS. Ownership and peer UID
    /// are checked first, and this same stream carries the Rex connection.
    pub fn new_with_socket_verifier(
        path: &'a Path,
        uid: u32,
        verify_peer: &'a (dyn Fn(&UnixStream) -> bool + Send + Sync),
    ) -> Self {
        Self {
            socket: VerifiedSocket {
                path,
                uid,
                verifier: PeerVerifier::Socket(verify_peer),
            },
        }
    }

    /// Inspect the verified peer without attaching to any session.
    pub async fn read_info(
        &self,
        client: ClientInfo,
    ) -> Result<rex_client::server::ServerInfo, RexError> {
        rex_client::server::read_server_info(&self.socket, client).await
    }

    /// Runs one bounded, typed operation on its own verified connection.
    /// The caller owns UI admission, serializing mutations, and polling.
    pub async fn run(
        &self,
        client: ClientInfo,
        action: EnrollmentAction,
    ) -> Result<Enrollment, EnrollmentError> {
        let (control, _) = ControlConnection::connect(&self.socket, ControlOptions::new(client))
            .await
            .map_err(EnrollmentError::from_rex)?;
        // Rex may take up to ten seconds to accept a sign-in request.
        let result = tokio::time::timeout(Duration::from_secs(15), enroll(&control, action))
            .await
            .unwrap_or(Err(EnrollmentError::Timeout));
        control.close().await;
        result
    }
}

struct VerifiedSocket<'a> {
    path: &'a Path,
    uid: u32,
    verifier: PeerVerifier<'a>,
}

enum PeerVerifier<'a> {
    Process(&'a (dyn Fn(u32) -> bool + Send + Sync)),
    Socket(&'a (dyn Fn(&UnixStream) -> bool + Send + Sync)),
}

impl RexTransport for VerifiedSocket<'_> {
    fn open(&self) -> OpenFuture<'_> {
        Box::pin(async move {
            if !self.path.is_absolute() {
                return Err(unverified());
            }
            SocketPolicy::OwnedBy(self.uid).check(self.path)?;
            let stream = UnixStream::connect(self.path).await?;
            let peer = stream.peer_cred()?;
            if peer.uid() != self.uid {
                return Err(unverified());
            }
            let verified = match self.verifier {
                PeerVerifier::Process(verify) => peer
                    .pid()
                    .and_then(|pid| u32::try_from(pid).ok())
                    .is_some_and(|pid| pid != 0 && verify(pid)),
                PeerVerifier::Socket(verify) => verify(&stream),
            };
            if !verified {
                return Err(unverified());
            }
            Ok(Box::new(stream) as BoxedIo)
        })
    }
}

fn unverified() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Rex server peer is unverified",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentAction {
    Status,
    BeginSignIn,
    Disable,
    SignOut,
}

#[derive(Debug, Deserialize)]
pub struct Enrollment {
    pub tailscale: Option<TailscaleEnrollment>,
}

#[derive(Debug, Deserialize)]
pub struct TailscaleEnrollment {
    #[serde(flatten)]
    pub status: TailscaleStatus,
    auth_url: Option<SignInUrl>,
}

impl TailscaleEnrollment {
    /// A transient value for validation and opening by the native host.
    /// Keep it out of renderer responses, preferences and logs.
    pub fn sign_in_url(&self) -> Option<&str> {
        match (self.status.state, &self.auth_url) {
            (TailscaleState::NeedsLogin, Some(url)) if !url.0.is_empty() => Some(&url.0),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
struct SignInUrl(String);

impl fmt::Debug for SignInUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignInUrl(<redacted>)")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum EnrollmentError {
    #[error("Rex enrollment is unavailable on this connection")]
    AccessDenied,
    #[error("This Rex server does not offer built-in Tailscale enrollment")]
    Unsupported,
    #[error("Rex's enrollment state is unknown")]
    UnknownState,
    #[error("Rex is already changing its enrollment state")]
    Conflict,
    #[error("Rex could not sign out while Tailscale is disabled")]
    SignOutWhileDisabled,
    #[error("Rex did not answer the enrollment request in time")]
    Timeout,
    #[error("Rex could not complete the enrollment request")]
    Unavailable,
}

impl EnrollmentError {
    fn from_rex(error: RexError) -> Self {
        match error {
            RexError::Io(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Self::AccessDenied
            }
            RexError::Server(error) if error.status == 403 => Self::AccessDenied,
            RexError::Server(error) => match error.code {
                ErrorCode::MethodNotFound | ErrorCode::NotSupported | ErrorCode::RevisionTooLow => {
                    Self::Unsupported
                }
                ErrorCode::Conflict => Self::Conflict,
                ErrorCode::Timeout => Self::Timeout,
                _ => Self::Unavailable,
            },
            RexError::Timeout(_) => Self::Timeout,
            _ => Self::Unavailable,
        }
    }
}

async fn request(
    control: &ControlConnection,
    method: &str,
    args: Value,
) -> Result<Enrollment, EnrollmentError> {
    control
        .call(method, &args)
        .await
        .map(|reply| reply.value)
        .map_err(EnrollmentError::from_rex)
}

async fn enroll(
    control: &ControlConnection,
    action: EnrollmentAction,
) -> Result<Enrollment, EnrollmentError> {
    let current = request(control, "server.status", json!({})).await?;
    if action == EnrollmentAction::Status {
        return Ok(current);
    }
    let tailscale = current
        .tailscale
        .as_ref()
        .ok_or(EnrollmentError::Unsupported)?;
    let (method, args) = match (action, tailscale.status.state) {
        (_, TailscaleState::Unknown) => return Err(EnrollmentError::UnknownState),
        (EnrollmentAction::BeginSignIn, TailscaleState::Disabled) => (
            "server.tailscale.enable",
            json!({ "allow_tailnet_members": false }),
        ),
        (EnrollmentAction::BeginSignIn, TailscaleState::NeedsLogin)
            if tailscale.sign_in_url().is_none() =>
        {
            ("server.tailscale.login", json!({}))
        }
        (EnrollmentAction::SignOut, TailscaleState::Disabled) => {
            return Err(EnrollmentError::SignOutWhileDisabled);
        }
        (EnrollmentAction::Disable, TailscaleState::Disabled)
        | (EnrollmentAction::BeginSignIn | EnrollmentAction::Status, _) => return Ok(current),
        (EnrollmentAction::Disable, _) => ("server.tailscale.disable", json!({})),
        (EnrollmentAction::SignOut, _) => ("server.tailscale.logout", json!({})),
    };
    request(control, method, args).await
}
