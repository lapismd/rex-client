//! The control connection: hello, requests, and ordered events.
//!
//! One driver task owns the WebSocket. Requests are matched to responses by
//! `id`; events are checked for gapless `seq` and forwarded in order.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::error::RexError;
use crate::protocol::{
    ClientInfo, EventPayload, ReconnectToken, Response, ServerMessage, decode_server_message,
    encode_hello, encode_request, expect_welcome,
};
use crate::transport::{RexSocket, RexTransport, open_websocket};
use crate::{CONTROL_PATH, CONTROL_SUBPROTOCOL};

/// The largest message this client accepts, before the server's own limit is
/// known. Every server allows at least 64 KiB and this one allows 1 MiB.
const RECEIVE_LIMIT: usize = 16 * 1024 * 1024;

/// How to open a control connection.
#[derive(Clone, Debug)]
pub struct ControlOptions {
    pub client: ClientInfo,
    /// The token from the last welcome, to continue that client.
    pub reconnect_token: Option<ReconnectToken>,
    /// How long to wait for the socket and the welcome. The server allows a
    /// hello 5 seconds.
    pub handshake_timeout: Duration,
    /// How often to ping the server. Rex pings every 120 seconds.
    pub ping_interval: Duration,
}

impl ControlOptions {
    pub fn new(client: ClientInfo) -> Self {
        Self {
            client,
            reconnect_token: None,
            handshake_timeout: Duration::from_secs(5),
            ping_interval: Duration::from_secs(120),
        }
    }
}

/// A method result with the response's `seq`.
///
/// Events whose `seq` is at most this one are already contained in `value`.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply<T> {
    pub seq: u64,
    pub value: T,
}

impl<T> Reply<T> {
    /// Whether an event with `event_seq` is already part of this result.
    pub fn covers(&self, event_seq: u64) -> bool {
        event_seq <= self.seq
    }
}

/// Why a control connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CloseCause {
    /// The server closed it, or it dropped (code 1006).
    Closed { code: u16, reason: String },
    /// An event arrived out of sequence; events may be missing.
    SeqGap { expected: u64, received: u64 },
    /// The server broke the protocol, such as by sending a binary frame.
    Protocol(String),
    /// The caller closed it.
    Local,
}

impl CloseCause {
    fn to_error(&self) -> RexError {
        match self {
            Self::Closed { code, reason } => RexError::Closed {
                code: *code,
                reason: reason.clone(),
            },
            Self::SeqGap { expected, received } => RexError::SeqGap {
                expected: *expected,
                received: *received,
            },
            Self::Protocol(message) => RexError::Protocol(message.clone()),
            Self::Local => RexError::Closed {
                code: 1000,
                reason: "closed by client".into(),
            },
        }
    }
}

/// What the driver delivers to the connection's event receiver.
#[derive(Clone, Debug, PartialEq)]
pub enum ControlEvent {
    Event {
        seq: u64,
        payload: EventPayload,
    },
    /// Sent once, last.
    Closed(CloseCause),
}

/// What the welcome said about this connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionInfo {
    pub client_id: Option<String>,
    /// True when this connection continued an earlier client. When false
    /// after a reconnect, the server started a new client: attach again.
    pub resumed: bool,
    pub api_revision: u32,
    pub api_server_revision: u32,
    pub features: Vec<String>,
    pub max_message_bytes: usize,
}

type Pending = HashMap<String, oneshot::Sender<Result<Response, RexError>>>;

struct Shared {
    pending: Mutex<Pending>,
    closed: Mutex<Option<CloseCause>>,
}

impl Shared {
    fn closed_error(&self) -> Option<RexError> {
        self.closed
            .lock()
            .expect("closed lock")
            .as_ref()
            .map(CloseCause::to_error)
    }
}

/// An open control connection.
pub struct ControlConnection {
    outgoing: mpsc::UnboundedSender<Message>,
    shared: Arc<Shared>,
    next_id: AtomicU64,
    info: ConnectionInfo,
    reconnect_token: Option<ReconnectToken>,
    driver: Option<JoinHandle<()>>,
}

impl std::fmt::Debug for ControlConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlConnection")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl ControlConnection {
    /// Opens a control connection and completes the hello.
    ///
    /// Returns the connection and the receiver of its events.
    pub async fn connect(
        transport: &dyn RexTransport,
        options: ControlOptions,
    ) -> Result<(Self, mpsc::UnboundedReceiver<ControlEvent>), RexError> {
        let hello = encode_hello(&options.client, options.reconnect_token.as_ref())?;
        let mut socket = tokio::time::timeout(
            options.handshake_timeout,
            open_websocket(transport, CONTROL_PATH, CONTROL_SUBPROTOCOL, RECEIVE_LIMIT),
        )
        .await
        .map_err(|_| RexError::Timeout("the control connection"))??;
        socket.send(Message::text(hello)).await?;

        let welcome = tokio::time::timeout(options.handshake_timeout, async {
            loop {
                match socket.next().await {
                    Some(Ok(Message::Text(text))) => return expect_welcome(text.as_str()),
                    Some(Ok(Message::Close(frame))) => return Err(close_error(frame)),
                    Some(Ok(Message::Binary(_))) => {
                        return Err(RexError::Protocol("binary frame before welcome".into()));
                    }
                    Some(Ok(_)) => continue,
                    Some(Err(error)) => return Err(error.into()),
                    None => {
                        return Err(RexError::Closed {
                            code: 1006,
                            reason: "connection dropped before welcome".into(),
                        });
                    }
                }
            }
        })
        .await
        .map_err(|_| RexError::Timeout("the welcome"))??;

        let max_message_bytes =
            usize::try_from(welcome.limits.max_message_bytes).unwrap_or(usize::MAX);
        let (client_id, resumed, reconnect_token) = match welcome.client {
            Some(client) => (
                Some(client.id),
                client.resumed,
                Some(client.reconnect_token),
            ),
            None => (None, false, None),
        };
        let info = ConnectionInfo {
            client_id,
            resumed,
            api_revision: welcome.api_revision,
            api_server_revision: welcome.api_server_revision,
            features: welcome.features.unwrap_or_default(),
            max_message_bytes,
        };

        let shared = Arc::new(Shared {
            pending: Mutex::new(HashMap::new()),
            closed: Mutex::new(None),
        });
        let (outgoing, outgoing_rx) = mpsc::unbounded_channel();
        let (events, events_rx) = mpsc::unbounded_channel();
        let driver = tokio::spawn(drive(
            socket,
            outgoing_rx,
            events,
            shared.clone(),
            options.ping_interval,
        ));
        Ok((
            Self {
                outgoing,
                shared,
                next_id: AtomicU64::new(1),
                info,
                reconnect_token,
                driver: Some(driver),
            },
            events_rx,
        ))
    }

    /// What the welcome said.
    pub fn info(&self) -> &ConnectionInfo {
        &self.info
    }

    /// The token to send in the next connection's hello to continue this
    /// client. Never log it.
    pub fn reconnect_token(&self) -> Option<&ReconnectToken> {
        self.reconnect_token.as_ref()
    }

    /// Whether the connection has ended.
    pub fn is_closed(&self) -> bool {
        self.shared.closed.lock().expect("closed lock").is_some()
    }

    /// Calls a method with raw JSON arguments.
    pub async fn call_value(&self, method: &str, payload: Value) -> Result<Reply<Value>, RexError> {
        if let Some(error) = self.shared.closed_error() {
            return Err(error);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed).to_string();
        let text = encode_request(&id, method, &payload)?;
        if text.len() > self.info.max_message_bytes {
            return Err(RexError::Protocol(format!(
                "{method} request is {} bytes, above the server's limit of {}",
                text.len(),
                self.info.max_message_bytes
            )));
        }
        let (tx, rx) = oneshot::channel();
        self.shared
            .pending
            .lock()
            .expect("pending lock")
            .insert(id.clone(), tx);
        if self.outgoing.send(Message::text(text)).is_err() {
            self.shared
                .pending
                .lock()
                .expect("pending lock")
                .remove(&id);
            return Err(self.shared.closed_error().unwrap_or(RexError::Closed {
                code: 1006,
                reason: "connection ended".into(),
            }));
        }
        let response = rx.await.map_err(|_| {
            self.shared.closed_error().unwrap_or(RexError::Closed {
                code: 1006,
                reason: "connection ended".into(),
            })
        })??;
        match response.error {
            Some(error) => Err(RexError::Server(error)),
            None => Ok(Reply {
                seq: response.seq,
                value: response
                    .payload
                    .unwrap_or_else(|| Value::Object(Default::default())),
            }),
        }
    }

    /// Calls a method with typed arguments and result.
    pub async fn call<A: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        args: &A,
    ) -> Result<Reply<R>, RexError> {
        let reply = self.call_value(method, serde_json::to_value(args)?).await?;
        let value = serde_json::from_value(reply.value)
            .map_err(|error| RexError::Protocol(format!("unexpected {method} result: {error}")))?;
        Ok(Reply {
            seq: reply.seq,
            value,
        })
    }

    /// Closes the connection with a close frame. The server then ends this
    /// client at once instead of holding it for a reconnect.
    pub async fn close(mut self) {
        let _ = self.outgoing.send(Message::Close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        })));
        if let Some(driver) = self.driver.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), driver).await;
        }
    }
}

impl Drop for ControlConnection {
    fn drop(&mut self) {
        // Dropping without a close frame leaves the client resumable on the
        // server for 60 seconds, as a network drop would.
        if let Some(driver) = &self.driver {
            driver.abort();
        }
    }
}

fn close_error(frame: Option<CloseFrame>) -> RexError {
    let (code, reason) = frame
        .map(|frame| (u16::from(frame.code), frame.reason.to_string()))
        .unwrap_or((1005, String::new()));
    RexError::Closed { code, reason }
}

async fn drive(
    mut socket: RexSocket,
    mut outgoing: mpsc::UnboundedReceiver<Message>,
    events: mpsc::UnboundedSender<ControlEvent>,
    shared: Arc<Shared>,
    ping_interval: Duration,
) {
    let mut last_seq = 0u64;
    let mut ping =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_interval, ping_interval);
    let cause = loop {
        tokio::select! {
            message = socket.next() => match message {
                Some(Ok(Message::Text(text))) => match decode_server_message(text.as_str()) {
                    Ok(ServerMessage::Response(response)) => {
                        let waiter = shared.pending.lock().expect("pending lock").remove(&response.id);
                        if let Some(waiter) = waiter {
                            let _ = waiter.send(Ok(response));
                        }
                    }
                    Ok(ServerMessage::Event { seq, payload }) => {
                        let expected = last_seq + 1;
                        if seq != expected {
                            break CloseCause::SeqGap { expected, received: seq };
                        }
                        last_seq = seq;
                        let _ = events.send(ControlEvent::Event { seq, payload });
                    }
                    Ok(ServerMessage::Welcome(_)) => {
                        break CloseCause::Protocol("a second welcome arrived".into());
                    }
                    Ok(ServerMessage::Unknown(_)) => {}
                    Err(error) => break CloseCause::Protocol(error.to_string()),
                },
                Some(Ok(Message::Binary(_))) => {
                    break CloseCause::Protocol("the server sent a binary frame".into());
                }
                Some(Ok(Message::Ping(_))) => {
                    // tungstenite queues the pong; flush it now.
                    let _ = socket.flush().await;
                }
                Some(Ok(Message::Close(frame))) => {
                    let RexError::Closed { code, reason } = close_error(frame) else {
                        unreachable!()
                    };
                    break CloseCause::Closed { code, reason };
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    break CloseCause::Closed { code: 1006, reason: error.to_string() };
                }
                None => break CloseCause::Closed { code: 1006, reason: "connection dropped".into() },
            },
            message = outgoing.recv() => match message {
                Some(message) => {
                    let closing = matches!(message, Message::Close(_));
                    if let Err(error) = socket.send(message).await {
                        break CloseCause::Closed { code: 1006, reason: error.to_string() };
                    }
                    if closing {
                        break CloseCause::Local;
                    }
                }
                None => break CloseCause::Local,
            },
            _ = ping.tick() => {
                if let Err(error) = socket.send(Message::Ping(Default::default())).await {
                    break CloseCause::Closed { code: 1006, reason: error.to_string() };
                }
            }
        }
    };
    *shared.closed.lock().expect("closed lock") = Some(cause.clone());
    let pending: Vec<_> = shared
        .pending
        .lock()
        .expect("pending lock")
        .drain()
        .collect();
    for (_, waiter) in pending {
        let _ = waiter.send(Err(cause.to_error()));
    }
    let _ = events.send(ControlEvent::Closed(cause));
    let _ = socket.close(None).await;
}
