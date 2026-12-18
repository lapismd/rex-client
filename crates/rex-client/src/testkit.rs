//! A fake Rex Server for tests, enabled by the `testkit` feature.
//!
//! It plays the server side of both protocols, in memory through
//! [`FakeRex::transport`] or on a real Unix socket through
//! [`FakeRex::serve_unix`]. Tests script method replies with
//! [`FakeRex::on_request`], push events with [`FakeRex::emit_event`], and
//! register terminal streams with [`FakeRex::register_stream`].

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::handshake::{
    ClientHandshake, RejectReason, StreamToken, decode_client_handshake, encode_reject,
    encode_welcome,
};
use crate::transport::{BoxedIo, OpenFuture, RexTransport};
use crate::{CONTROL_PATH, CONTROL_SUBPROTOCOL, DATA_PATH, TERMINAL_SUBPROTOCOL};

/// How the fake answers one request.
#[derive(Clone, Debug)]
pub enum FakeReply {
    Ok(Value),
    Error {
        code: String,
        message: String,
        status: u16,
    },
    /// Emits `before` (covered by the response `seq`), then `after` (sent
    /// before the response but not covered by it), then `reply`.
    WithEvents {
        before: Vec<Value>,
        after: Vec<Value>,
        reply: Box<FakeReply>,
    },
    /// Never answers.
    Silent,
}

impl FakeReply {
    pub fn error(code: &str, status: u16) -> Self {
        Self::Error {
            code: code.into(),
            message: format!("fake {code}"),
            status,
        }
    }
}

/// What the welcome says.
#[derive(Clone, Debug)]
pub struct FakeWelcome {
    /// Newest control revision this server accepts.
    pub api_revision: u32,
    pub client_id: String,
    pub reconnect_token: String,
    /// Whether a hello that carries `reconnect_token` resumes.
    pub accept_resume: bool,
    pub max_message_bytes: u64,
    /// Close with this code and reason instead of welcoming.
    pub refuse: Option<(u16, String)>,
}

impl Default for FakeWelcome {
    fn default() -> Self {
        Self {
            api_revision: crate::API_REVISION,
            client_id: "client:fake".into(),
            reconnect_token: "fake-reconnect-token".into(),
            accept_resume: true,
            max_message_bytes: 1024 * 1024,
            refuse: None,
        }
    }
}

/// How a scripted stream ends once all its data is sent.
#[derive(Clone, Debug)]
pub enum FakeStreamEnd {
    Close(u16, String),
    /// Keep the connection open.
    Hold,
}

/// A scripted terminal stream.
#[derive(Clone, Debug)]
pub struct FakeStreamScript {
    pub token: [u8; 16],
    pub nonce: u64,
    pub retention_ms: u32,
    /// The whole stream, snapshot included.
    pub data: Vec<u8>,
    /// Bytes per data message.
    pub chunk: usize,
    /// Drop the first connection without a close frame once this many bytes
    /// were sent.
    pub drop_after: Option<usize>,
    pub end: FakeStreamEnd,
}

#[derive(Debug)]
struct FakeStream {
    script: FakeStreamScript,
    sent: usize,
    dropped: bool,
}

enum ControlCmd {
    Text(String),
    Binary(Vec<u8>),
    Event(Value),
    Drop,
    Close(u16, String),
}

type Handler = Box<dyn FnMut(&str, &Value) -> FakeReply + Send>;

struct Inner {
    handler: Mutex<Handler>,
    requests: Mutex<Vec<(String, Value)>>,
    hellos: Mutex<Vec<Value>>,
    upgrades: Mutex<Vec<(String, String)>>,
    welcome: Mutex<FakeWelcome>,
    controls: Mutex<Vec<mpsc::UnboundedSender<ControlCmd>>>,
    tickets: Mutex<HashMap<[u8; 16], Arc<Mutex<FakeStream>>>>,
    tokens: Mutex<HashMap<[u8; 16], Arc<Mutex<FakeStream>>>>,
    resumes: Mutex<Vec<u64>>,
}

/// The fake server. Clones share state.
#[derive(Clone)]
pub struct FakeRex {
    inner: Arc<Inner>,
}

impl Default for FakeRex {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeRex {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                handler: Mutex::new(Box::new(|method, _| FakeReply::Error {
                    code: "method_not_found".into(),
                    message: format!("no fake for {method}"),
                    status: 404,
                })),
                requests: Mutex::new(Vec::new()),
                hellos: Mutex::new(Vec::new()),
                upgrades: Mutex::new(Vec::new()),
                welcome: Mutex::new(FakeWelcome::default()),
                controls: Mutex::new(Vec::new()),
                tickets: Mutex::new(HashMap::new()),
                tokens: Mutex::new(HashMap::new()),
                resumes: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Sets how requests are answered.
    pub fn on_request(&self, handler: impl FnMut(&str, &Value) -> FakeReply + Send + 'static) {
        *self.inner.handler.lock().unwrap() = Box::new(handler);
    }

    pub fn set_welcome(&self, welcome: FakeWelcome) {
        *self.inner.welcome.lock().unwrap() = welcome;
    }

    /// Every request received so far, as `(method, payload)`.
    pub fn requests(&self) -> Vec<(String, Value)> {
        self.inner.requests.lock().unwrap().clone()
    }

    /// Upgrade paths and Host headers, in connection order.
    pub fn upgrades(&self) -> Vec<(String, String)> {
        self.inner.upgrades.lock().unwrap().clone()
    }

    /// Every hello received so far.
    pub fn hellos(&self) -> Vec<Value> {
        self.inner.hellos.lock().unwrap().clone()
    }

    /// Byte counts of every RESUME received.
    pub fn resumes(&self) -> Vec<u64> {
        self.inner.resumes.lock().unwrap().clone()
    }

    /// Sends an event to every open control connection, with that
    /// connection's next `seq`.
    pub fn emit_event(&self, payload: Value) {
        self.broadcast(|| ControlCmd::Event(payload.clone()));
    }

    /// Sends a `session_event`.
    pub fn emit_session_event(&self, session_id: &str, kind: &str, payload: Value) {
        self.emit_event(session_event(session_id, kind, payload));
    }

    /// Sends a raw text frame, such as an event with a wrong `seq`.
    pub fn emit_raw(&self, text: &str) {
        let text = text.to_owned();
        self.broadcast(|| ControlCmd::Text(text.clone()));
    }

    /// Sends a binary frame, which the control protocol forbids.
    pub fn emit_binary(&self, bytes: &[u8]) {
        let bytes = bytes.to_vec();
        self.broadcast(|| ControlCmd::Binary(bytes.clone()));
    }

    /// Drops every control connection without a close frame.
    pub fn drop_controls(&self) {
        self.broadcast(|| ControlCmd::Drop);
    }

    /// Closes every control connection with a close frame.
    pub fn close_controls(&self, code: u16, reason: &str) {
        let reason = reason.to_owned();
        self.broadcast(|| ControlCmd::Close(code, reason.clone()));
    }

    fn broadcast(&self, make: impl Fn() -> ControlCmd) {
        self.inner
            .controls
            .lock()
            .unwrap()
            .retain(|control| control.send(make()).is_ok());
    }

    /// Registers a stream that a HELLO with `ticket` opens.
    pub fn register_stream(&self, ticket: [u8; 16], script: FakeStreamScript) {
        let token = script.token;
        let stream = Arc::new(Mutex::new(FakeStream {
            script,
            sent: 0,
            dropped: false,
        }));
        self.inner
            .tickets
            .lock()
            .unwrap()
            .insert(ticket, stream.clone());
        self.inner.tokens.lock().unwrap().insert(token, stream);
    }

    /// A transport that serves this fake in memory.
    pub fn transport(&self) -> FakeTransport {
        FakeTransport {
            rex: self.clone(),
            authority: None,
        }
    }

    /// Serves this fake on a Unix socket until the task is aborted.
    pub async fn serve_unix(&self, path: &Path) -> std::io::Result<JoinHandle<()>> {
        let listener = tokio::net::UnixListener::bind(path)?;
        let rex = self.clone();
        Ok(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(rex.clone().serve(stream));
            }
        }))
    }

    async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(self, io: S) {
        let route = Arc::new(Mutex::new(String::new()));
        let seen = route.clone();
        let inner = self.inner.clone();
        let callback = move |request: &Request, mut response: Response| {
            let path = request.uri().path().to_owned();
            let host = request
                .headers()
                .get("Host")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            inner
                .upgrades
                .lock()
                .unwrap()
                .push((path.clone(), host.to_owned()));
            let wanted = match path.as_str() {
                CONTROL_PATH => CONTROL_SUBPROTOCOL,
                DATA_PATH => TERMINAL_SUBPROTOCOL,
                _ => "",
            };
            let offered = request
                .headers()
                .get("Sec-WebSocket-Protocol")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            if !wanted.is_empty() && offered.split(',').any(|p| p.trim() == wanted) {
                response
                    .headers_mut()
                    .insert("Sec-WebSocket-Protocol", HeaderValue::from_static(wanted));
            }
            *seen.lock().unwrap() = path;
            Ok(response)
        };
        let Ok(socket) = tokio_tungstenite::accept_hdr_async(io, callback).await else {
            return;
        };
        let path = route.lock().unwrap().clone();
        match path.as_str() {
            CONTROL_PATH => self.serve_control(socket).await,
            DATA_PATH => self.serve_data(socket).await,
            _ => {}
        }
    }

    async fn serve_control<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        mut socket: WebSocketStream<S>,
    ) {
        let Some(Ok(Message::Text(hello))) = socket.next().await else {
            return;
        };
        let hello: Value = serde_json::from_str(hello.as_str()).unwrap_or(Value::Null);
        self.inner.hellos.lock().unwrap().push(hello.clone());
        let welcome = self.inner.welcome.lock().unwrap().clone();
        if let Some((code, reason)) = welcome.refuse {
            let _ = socket
                .close(Some(CloseFrame {
                    code: CloseCode::from(code),
                    reason: reason.into(),
                }))
                .await;
            return;
        }
        let resumed = welcome.accept_resume
            && hello.get("reconnect_token").and_then(Value::as_str)
                == Some(welcome.reconnect_token.as_str());
        let welcome_message = json!({
            "type": "welcome",
            "protocol": CONTROL_SUBPROTOCOL,
            "limits": {"max_message_bytes": welcome.max_message_bytes},
            "client": {"id": welcome.client_id, "reconnect_token": welcome.reconnect_token, "resumed": resumed},
            "features": [],
            "api_revision": hello["api_revision"].as_u64().unwrap_or(0).min(u64::from(welcome.api_revision)),
            "api_server_revision": welcome.api_revision,
            "api_min_revision": 0,
        });
        if socket
            .send(Message::text(welcome_message.to_string()))
            .await
            .is_err()
        {
            return;
        }

        let (commands, mut command_rx) = mpsc::unbounded_channel();
        self.inner.controls.lock().unwrap().push(commands);
        let mut seq = 0u64;
        loop {
            tokio::select! {
                message = socket.next() => {
                    let Some(Ok(message)) = message else { return };
                    let Message::Text(text) = message else {
                        if let Message::Close(_) = message { return; }
                        continue;
                    };
                    let request: Value = serde_json::from_str(text.as_str()).unwrap_or(Value::Null);
                    let id = request.get("id").cloned().unwrap_or(Value::Null);
                    let method = request.get("method").and_then(Value::as_str).unwrap_or_default().to_owned();
                    let payload = request.get("payload").cloned().unwrap_or(Value::Null);
                    self.inner.requests.lock().unwrap().push((method.clone(), payload.clone()));
                    let reply = {
                        let mut handler = self.inner.handler.lock().unwrap();
                        (*handler)(&method, &payload)
                    };
                    if !answer(&mut socket, &id, reply, &mut seq).await {
                        return;
                    }
                }
                command = command_rx.recv() => match command {
                    Some(ControlCmd::Event(payload)) => {
                        seq += 1;
                        let event = json!({"type": "event", "seq": seq, "payload": payload});
                        if socket.send(Message::text(event.to_string())).await.is_err() { return; }
                    }
                    Some(ControlCmd::Text(text)) => {
                        if socket.send(Message::text(text)).await.is_err() { return; }
                    }
                    Some(ControlCmd::Binary(bytes)) => {
                        if socket.send(Message::binary(bytes)).await.is_err() { return; }
                    }
                    Some(ControlCmd::Close(code, reason)) => {
                        let _ = socket.close(Some(CloseFrame { code: CloseCode::from(code), reason: reason.into() })).await;
                        return;
                    }
                    Some(ControlCmd::Drop) | None => return,
                },
            }
        }
    }

    async fn serve_data<S: AsyncRead + AsyncWrite + Unpin>(self, mut socket: WebSocketStream<S>) {
        let Some(Ok(Message::Binary(handshake))) = socket.next().await else {
            return;
        };
        let reject = |reason| Message::binary(encode_reject(reason).to_vec());
        let stream = match decode_client_handshake(&handshake) {
            Some(ClientHandshake::Hello(ticket)) => {
                // A ticket works once.
                let stream = self.inner.tickets.lock().unwrap().remove(&ticket);
                match stream {
                    Some(stream) => stream,
                    None => {
                        let _ = socket.send(reject(RejectReason::InvalidCredential)).await;
                        return;
                    }
                }
            }
            Some(ClientHandshake::Resume { token, received }) => {
                self.inner.resumes.lock().unwrap().push(received);
                let Some(stream) = self.inner.tokens.lock().unwrap().get(&token).cloned() else {
                    let _ = socket.send(reject(RejectReason::InvalidCredential)).await;
                    return;
                };
                let sent = stream.lock().unwrap().sent as u64;
                if received != sent {
                    let reason = if received < sent {
                        RejectReason::Unavailable
                    } else {
                        RejectReason::Malformed
                    };
                    let _ = socket.send(reject(reason)).await;
                    return;
                }
                stream
            }
            None => {
                let _ = socket.send(reject(RejectReason::Malformed)).await;
                return;
            }
        };
        let (token, retention_ms, nonce) = {
            let stream = stream.lock().unwrap();
            (
                stream.script.token,
                stream.script.retention_ms,
                stream.script.nonce,
            )
        };
        let welcome = encode_welcome(&StreamToken::from_bytes(token), retention_ms, nonce);
        if socket
            .send(Message::binary(welcome.to_vec()))
            .await
            .is_err()
        {
            return;
        }
        loop {
            let (part, drop_now, end) = {
                let mut stream = stream.lock().unwrap();
                let script = &stream.script;
                if stream.sent >= script.data.len() {
                    (None, false, Some(script.end.clone()))
                } else {
                    let mut stop = (stream.sent + script.chunk).min(script.data.len());
                    let mut drop_now = false;
                    if let Some(drop_after) = script.drop_after
                        && !stream.dropped
                    {
                        if stream.sent >= drop_after {
                            drop_now = true;
                        } else {
                            stop = stop.min(drop_after);
                        }
                    }
                    if drop_now {
                        stream.dropped = true;
                        (None, true, None)
                    } else {
                        let part = script.data[stream.sent..stop].to_vec();
                        stream.sent = stop;
                        (Some(part), false, None)
                    }
                }
            };
            if drop_now {
                return;
            }
            if let Some(part) = part {
                if socket.send(Message::binary(part)).await.is_err() {
                    return;
                }
                continue;
            }
            match end {
                Some(FakeStreamEnd::Close(code, reason)) => {
                    let _ = socket
                        .close(Some(CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.into(),
                        }))
                        .await;
                    return;
                }
                _ => {
                    // Hold: wait for the client to go away.
                    while let Some(Ok(message)) = socket.next().await {
                        if matches!(message, Message::Close(_)) {
                            return;
                        }
                    }
                    return;
                }
            }
        }
    }
}

async fn answer<S: AsyncRead + AsyncWrite + Unpin>(
    socket: &mut WebSocketStream<S>,
    id: &Value,
    reply: FakeReply,
    seq: &mut u64,
) -> bool {
    let mut reply = reply;
    let mut after = Vec::new();
    if let FakeReply::WithEvents {
        before,
        after: later,
        reply: inner,
    } = reply
    {
        for payload in before {
            *seq += 1;
            let event = json!({"type": "event", "seq": *seq, "payload": payload});
            if socket.send(Message::text(event.to_string())).await.is_err() {
                return false;
            }
        }
        after = later;
        reply = *inner;
    }
    let response_seq = *seq;
    for payload in after {
        *seq += 1;
        let event = json!({"type": "event", "seq": *seq, "payload": payload});
        if socket.send(Message::text(event.to_string())).await.is_err() {
            return false;
        }
    }
    let response = match reply {
        FakeReply::Ok(payload) => {
            json!({"type": "response", "id": id, "seq": response_seq, "payload": payload})
        }
        FakeReply::Error {
            code,
            message,
            status,
        } => json!({"type": "response", "id": id, "seq": response_seq,
                    "error": {"code": code, "message": message, "status": status}}),
        FakeReply::Silent | FakeReply::WithEvents { .. } => return true,
    };
    socket
        .send(Message::text(response.to_string()))
        .await
        .is_ok()
}

/// A `session_event` payload.
pub fn session_event(session_id: &str, kind: &str, payload: Value) -> Value {
    json!({
        "type": "session_event",
        "payload": {"session_id": session_id, "event": {"type": kind, "payload": payload}}
    })
}

/// In-memory transport to a [`FakeRex`].
#[derive(Clone)]
pub struct FakeTransport {
    rex: FakeRex,
    authority: Option<String>,
}

impl FakeTransport {
    /// Simulate an external transport's upgrade authority in memory.
    pub fn with_websocket_authority(mut self, authority: Option<&str>) -> Self {
        self.authority = authority.map(str::to_owned);
        self
    }
}

impl RexTransport for FakeTransport {
    fn websocket_authority(&self) -> Option<&str> {
        self.authority.as_deref()
    }

    fn open(&self) -> OpenFuture<'_> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(256 * 1024);
            tokio::spawn(self.rex.clone().serve(server));
            Ok(Box::new(client) as BoxedIo)
        })
    }
}

/// A stand-in for `ssh -L listen.sock:target.sock`: a byte proxy from one
/// Unix socket to another, created with mode 0600 as OpenSSH does.
///
/// [`UnixForward::close`] drops the listener and every proxied connection,
/// as a tunnel that dies does.
pub struct UnixForward {
    listen: std::path::PathBuf,
    tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl UnixForward {
    /// Listens on `listen` and forwards each connection to `target`.
    pub async fn start(listen: &Path, target: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::remove_file(listen);
        let listener = tokio::net::UnixListener::bind(listen)?;
        std::fs::set_permissions(listen, std::fs::Permissions::from_mode(0o600))?;
        let tasks: Arc<Mutex<Vec<tokio::task::AbortHandle>>> = Arc::default();
        let target = target.to_owned();
        let held = tasks.clone();
        let accept = tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let target = target.clone();
                let proxy = tokio::spawn(async move {
                    if let Ok(mut outbound) = tokio::net::UnixStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
                held.lock().unwrap().push(proxy.abort_handle());
            }
        });
        tasks.lock().unwrap().push(accept.abort_handle());
        Ok(Self {
            listen: listen.to_owned(),
            tasks,
        })
    }

    /// The forwarded socket that clients connect to.
    pub fn path(&self) -> &Path {
        &self.listen
    }

    /// Stops forwarding, drops every proxied connection, and removes the
    /// socket.
    pub fn close(&self) {
        for task in self.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.listen);
    }
}

impl Drop for UnixForward {
    fn drop(&mut self) {
        self.close();
    }
}
