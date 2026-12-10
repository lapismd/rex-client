//! Byte-stream transports and the WebSocket handshake on top of them.

use std::future::Future;
use std::io;
use std::path::PathBuf;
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
    fn open(&self) -> OpenFuture<'_>;
}

/// Connects over the server's local Unix socket.
#[derive(Clone, Debug)]
pub struct UnixTransport {
    path: PathBuf,
}

impl UnixTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl RexTransport for UnixTransport {
    fn open(&self) -> OpenFuture<'_> {
        Box::pin(async move {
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
    let io = transport.open().await?;
    // Over a Unix socket any host works; the server routes by path.
    let mut request = format!("ws://localhost{path}").into_client_request()?;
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
