//! Byte-stream transports and the WebSocket handshake on top of them.

use std::future::Future;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::error::RexError;

/// An asynchronous byte stream that a WebSocket can run over.
pub trait AsyncIo: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncIo for T {}

/// A boxed byte stream.
pub type BoxedIo = Box<dyn AsyncIo>;

/// A WebSocket over a transport's byte stream.
pub type RexSocket = WebSocketStream<BoxedIo>;

/// The future returned by [`RexTransport::open`].
pub type OpenFuture<'a> = Pin<Box<dyn Future<Output = io::Result<BoxedIo>> + Send + 'a>>;

/// Opens fresh byte streams to one Rex Server.
///
/// Each control or data connection opens its own stream.
pub trait RexTransport: Send + Sync {
    /// DNS hostname for the HTTP Host header on an already authenticated TLS
    /// stream. The transport must verify this same name when opening the stream.
    /// Unix-socket transports leave this unset and use localhost.
    fn websocket_authority(&self) -> Option<&str> {
        None
    }

    fn open(&self) -> OpenFuture<'_>;
}

/// What [`UnixTransport`] checks about the socket before each connect
/// (RXC-TRN-005).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SocketPolicy {
    /// Connect to whatever is at the path, as the local Rex default does.
    #[default]
    Any,
    /// Connect only when the socket and its directory are private to `uid`.
    ///
    /// Use this for a socket another process forwards, such as the local end
    /// of `ssh -L local.sock:remote.sock`. The path must be a socket, not a
    /// symlink, owned by `uid` with no group or other permission bits. Its
    /// directory must be owned by `uid` or root and must not be group- or
    /// other-writable, because some systems (macOS) do not check a socket's
    /// own permission bits on connect.
    OwnedBy(u32),
}

impl SocketPolicy {
    /// Checks `path` against this policy without connecting.
    pub fn check(self, path: &Path) -> io::Result<()> {
        let SocketPolicy::OwnedBy(uid) = self else {
            return Ok(());
        };
        let denied = |reason: &str| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("Rex socket {reason}"),
            ))
        };
        let socket = std::fs::symlink_metadata(path)?;
        if !socket.file_type().is_socket() {
            return denied("is not a Unix socket");
        }
        if socket.uid() != uid {
            return denied("is owned by another user");
        }
        if socket.mode() & 0o077 != 0 {
            return denied("is reachable by other users");
        }
        let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        else {
            return denied("has no directory");
        };
        let directory = std::fs::metadata(parent)?;
        if directory.uid() != uid && directory.uid() != 0 {
            return denied("directory is owned by another user");
        }
        if directory.mode() & 0o022 != 0 {
            return denied("directory is writable by other users");
        }
        Ok(())
    }
}

/// Connects over a Unix socket: the server's own, or a forwarded one.
#[derive(Clone, Debug)]
pub struct UnixTransport {
    path: PathBuf,
    policy: SocketPolicy,
}

impl UnixTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            policy: SocketPolicy::Any,
        }
    }

    /// Checks the socket against `policy` before every connect, so a
    /// restarted forward is checked again.
    pub fn with_policy(mut self, policy: SocketPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn policy(&self) -> SocketPolicy {
        self.policy
    }
}

impl RexTransport for UnixTransport {
    fn open(&self) -> OpenFuture<'_> {
        Box::pin(async move {
            self.policy.check(&self.path)?;
            let stream = tokio::net::UnixStream::connect(&self.path).await?;
            Ok(Box::new(stream) as BoxedIo)
        })
    }
}

/// Opens a WebSocket at `path` with `subprotocol`, failing unless the server
/// agrees to that subprotocol.
pub async fn open_websocket(
    transport: &dyn RexTransport,
    path: &str,
    subprotocol: &'static str,
    max_message_bytes: usize,
) -> Result<RexSocket, RexError> {
    // Construct the upgrade before opening a stream. An authority must not
    // be able to introduce userinfo, a port, another path or request headers.
    let mut request = match transport.websocket_authority() {
        None => format!("ws://localhost{path}"),
        Some(host) => {
            if host.len() > 253
                || !host.split('.').all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-')
                })
            {
                return Err(RexError::Protocol("invalid WebSocket authority".into()));
            }
            format!("wss://{host}{path}")
        }
    }
    .into_client_request()?;
    let io = transport.open().await?;
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        HeaderValue::from_static(subprotocol),
    );
    let config = WebSocketConfig::default()
        .max_message_size(Some(max_message_bytes))
        .max_frame_size(Some(max_message_bytes));
    let (socket, response) =
        tokio_tungstenite::client_async_with_config(request, io, Some(config)).await?;
    let agreed = response
        .headers()
        .get("Sec-WebSocket-Protocol")
        .and_then(|value| value.to_str().ok());
    if agreed != Some(subprotocol) {
        return Err(RexError::Protocol(format!(
            "server did not agree to subprotocol {subprotocol}"
        )));
    }
    Ok(socket)
}
