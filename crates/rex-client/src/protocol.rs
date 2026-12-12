//! Control connection message shapes for API revision 18.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{RexError, ServerError};
use crate::methods::{ProcessInfo, ProgramExit, ProgramStatusRecord, TerminalTitle};
use crate::{API_MIN_REVISION, API_REVISION, CONTROL_SUBPROTOCOL};

/// The creator of terminal blocks.
pub const TERMINAL_CREATOR: &str = "com.superlogical.terminal";

/// A hello must stay below this many bytes; it can carry a reconnect token.
pub const HELLO_LIMIT: usize = 512;

/// How the client describes itself to the server.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ClientInfo {
    /// `app`, `cli`, `agent`, or `other`.
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    pub name: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl ClientInfo {
    /// An application client with the current platform.
    pub fn app(name: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            kind: "app".into(),
            platform: Some(current_platform().into()),
            name: name.into(),
            version: version.into(),
            label: None,
        }
    }
}

fn current_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "linux" => "linux",
        "windows" => "windows",
        "freebsd" => "freebsd",
        _ => "other",
    }
}

/// The secret a client presents to continue itself after a drop.
///
/// It is never printed, serialized, or included in errors.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct ReconnectToken(String);

impl ReconnectToken {
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ReconnectToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReconnectToken(<redacted>)")
    }
}

#[derive(Serialize)]
struct Hello<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    api_revision: u32,
    api_min_revision: u32,
    client: &'a ClientInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    reconnect_token: Option<&'a str>,
}

/// Encodes a hello, refusing one that reaches [`HELLO_LIMIT`].
pub fn encode_hello(
    client: &ClientInfo,
    reconnect_token: Option<&ReconnectToken>,
) -> Result<String, RexError> {
    let text = serde_json::to_string(&Hello {
        kind: "hello",
        api_revision: API_REVISION,
        api_min_revision: API_MIN_REVISION,
        client,
        reconnect_token: reconnect_token.map(ReconnectToken::expose),
    })?;
    if text.len() >= HELLO_LIMIT {
        return Err(RexError::Protocol(format!(
            "hello is {} bytes; it must stay below {HELLO_LIMIT}",
            text.len()
        )));
    }
    Ok(text)
}

/// The server's welcome.
#[derive(Debug, Deserialize)]
pub struct Welcome {
    pub protocol: String,
    pub limits: Limits,
    #[serde(default)]
    pub client: Option<WelcomeClient>,
    #[serde(default)]
    pub features: Option<Vec<String>>,
    #[serde(default)]
    pub api_revision: u32,
    #[serde(default)]
    pub api_server_revision: u32,
    #[serde(default)]
    pub api_min_revision: u32,
}

#[derive(Debug, Deserialize)]
pub struct Limits {
    pub max_message_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub struct WelcomeClient {
    pub id: String,
    pub reconnect_token: ReconnectToken,
    #[serde(default)]
    pub resumed: bool,
}

/// A response to a request.
#[derive(Debug, Deserialize)]
pub struct Response {
    pub id: String,
    pub seq: u64,
    #[serde(default)]
    pub payload: Option<Value>,
    #[serde(default)]
    pub error: Option<ServerError>,
}

/// An event's name and fields.
#[derive(Clone, Debug, Deserialize, PartialEq)]
pub struct EventPayload {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub payload: Value,
}

impl EventPayload {
    /// For a `session_event`, the session and the inner event.
    pub fn session_event(&self) -> Option<(&str, SessionEvent)> {
        if self.kind != "session_event" {
            return None;
        }
        let session_id = self.payload.get("session_id")?.as_str()?;
        let event = self.payload.get("event")?;
        let kind = event.get("type")?.as_str()?.to_owned();
        let payload = event.get("payload").cloned().unwrap_or(Value::Null);
        Some((session_id, SessionEvent { kind, payload }))
    }
}

/// An event that happened inside a session.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionEvent {
    pub kind: String,
    pub payload: Value,
}

impl SessionEvent {
    /// The `revision` of a `session_view_changed`.
    pub fn view_revision(&self) -> Option<u64> {
        (self.kind == "session_view_changed")
            .then(|| self.payload.get("revision")?.as_u64())
            .flatten()
    }

    /// A string field of the event.
    pub fn field(&self, name: &str) -> Option<&str> {
        self.payload.get(name)?.as_str()
    }

    /// For a `block_event`, the block, its creator, and the inner event.
    pub fn block_event(&self) -> Option<BlockEvent> {
        if self.kind != "block_event" {
            return None;
        }
        let text = |name: &str| Some(self.payload.get(name)?.as_str()?.to_owned());
        Some(BlockEvent {
            block_id: text("block_id")?,
            creator_name: text("creator_name").unwrap_or_default(),
            name: text("name")?,
            payload: self.payload.get("payload").cloned().unwrap_or(Value::Null),
        })
    }
}

/// An event a block sent, such as a terminal's `process_changed`.
#[derive(Clone, Debug, PartialEq)]
pub struct BlockEvent {
    pub block_id: String,
    pub creator_name: String,
    /// The event's name without its creator, such as `title_changed`.
    pub name: String,
    pub payload: Value,
}

/// The terminal block events a program-aware client follows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TerminalEvent {
    ProcessChanged {
        /// Counts this terminal's `process_changed` events from 1.
        generation: u64,
        foreground: Option<ProcessInfo>,
        ancestors: Vec<ProcessInfo>,
    },
    /// One record was created or replaced whole. `id` is `""` for the root.
    ProgramStatusChanged {
        id: String,
        record: ProgramStatusRecord,
        reason: String,
    },
    /// Records were removed; the root is `""`.
    ProgramStatusRemoved {
        ids: Vec<String>,
        reason: String,
    },
    ChildExited(ProgramExit),
    TitleChanged(TerminalTitle),
}

#[derive(Deserialize)]
struct ProcessChanged {
    #[serde(default)]
    generation: u64,
    #[serde(default)]
    foreground: Option<ProcessInfo>,
    #[serde(default)]
    ancestors: Option<Vec<ProcessInfo>>,
}

#[derive(Deserialize)]
struct StatusChanged {
    id: String,
    record: ProgramStatusRecord,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
struct StatusRemoved {
    ids: Vec<String>,
    #[serde(default)]
    reason: String,
}

impl BlockEvent {
    /// Decodes a terminal event this crate types. Other creators, other
    /// names, and malformed payloads give `None` and are skipped.
    pub fn terminal_event(&self) -> Option<TerminalEvent> {
        if self.creator_name != TERMINAL_CREATOR {
            return None;
        }
        let payload = self.payload.clone();
        Some(match self.name.as_str() {
            "process_changed" => {
                let event: ProcessChanged = serde_json::from_value(payload).ok()?;
                TerminalEvent::ProcessChanged {
                    generation: event.generation,
                    foreground: event.foreground,
                    ancestors: event.ancestors.unwrap_or_default(),
                }
            }
            "program_status_changed" => {
                let event: StatusChanged = serde_json::from_value(payload).ok()?;
                TerminalEvent::ProgramStatusChanged {
                    id: event.id,
                    record: event.record,
                    reason: event.reason,
                }
            }
            "program_status_removed" => {
                let event: StatusRemoved = serde_json::from_value(payload).ok()?;
                TerminalEvent::ProgramStatusRemoved {
                    ids: event.ids,
                    reason: event.reason,
                }
            }
            "child_exited" => TerminalEvent::ChildExited(serde_json::from_value(payload).ok()?),
            "title_changed" => TerminalEvent::TitleChanged(serde_json::from_value(payload).ok()?),
            _ => return None,
        })
    }
}

/// One decoded server message.
#[derive(Debug)]
pub enum ServerMessage {
    Welcome(Welcome),
    Response(Response),
    Event {
        seq: u64,
        payload: EventPayload,
    },
    /// A type this client doesn't know; newer servers may add some.
    Unknown(String),
}

/// Decodes a text frame from the server.
pub fn decode_server_message(text: &str) -> Result<ServerMessage, RexError> {
    let value: Value = serde_json::from_str(text)?;
    let kind = value
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| RexError::Protocol("message has no type".into()))?;
    Ok(match kind {
        "welcome" => ServerMessage::Welcome(serde_json::from_value(value)?),
        "response" => ServerMessage::Response(serde_json::from_value(value)?),
        "event" => {
            let seq = value
                .get("seq")
                .and_then(Value::as_u64)
                .ok_or_else(|| RexError::Protocol("event has no seq".into()))?;
            let payload = serde_json::from_value(
                value
                    .get("payload")
                    .cloned()
                    .ok_or_else(|| RexError::Protocol("event has no payload".into()))?,
            )?;
            ServerMessage::Event { seq, payload }
        }
        other => ServerMessage::Unknown(other.to_owned()),
    })
}

/// Checks the first message is a well-formed welcome for our protocol.
pub fn expect_welcome(text: &str) -> Result<Welcome, RexError> {
    match decode_server_message(text)? {
        ServerMessage::Welcome(welcome) if welcome.protocol == CONTROL_SUBPROTOCOL => Ok(welcome),
        ServerMessage::Welcome(welcome) => Err(RexError::Protocol(format!(
            "welcome names protocol {:?}, expected {CONTROL_SUBPROTOCOL}",
            welcome.protocol
        ))),
        _ => Err(RexError::Protocol(
            "the first server message was not a welcome".into(),
        )),
    }
}

/// Encodes a request frame.
pub fn encode_request(id: &str, method: &str, payload: &Value) -> Result<String, RexError> {
    #[derive(Serialize)]
    struct Request<'a> {
        #[serde(rename = "type")]
        kind: &'static str,
        id: &'a str,
        method: &'a str,
        #[serde(skip_serializing_if = "Value::is_null")]
        payload: &'a Value,
    }
    Ok(serde_json::to_string(&Request {
        kind: "request",
        id,
        method,
        payload,
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_pins_revision_and_omits_absent_token() {
        let text = encode_hello(&ClientInfo::app("lapis", "0.1.0"), None).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["type"], "hello");
        assert_eq!(value["api_revision"], 22);
        assert_eq!(value["api_min_revision"], 18);
        assert!(value.get("reconnect_token").is_none());
    }

    #[test]
    fn oversized_hello_is_refused() {
        let mut client = ClientInfo::app("lapis", "0.1.0");
        client.name = "x".repeat(600);
        assert!(encode_hello(&client, None).is_err());
    }

    #[test]
    fn token_is_redacted_in_debug() {
        let token: ReconnectToken = serde_json::from_str("\"secret-token\"").unwrap();
        assert!(!format!("{token:?}").contains("secret"));
    }

    #[test]
    fn welcome_with_wrong_protocol_fails() {
        let text = r#"{"type":"welcome","protocol":"other","limits":{"max_message_bytes":65536}}"#;
        assert!(expect_welcome(text).is_err());
    }

    #[test]
    fn welcome_ignores_unknown_fields() {
        let text = r#"{"type":"welcome","protocol":"rex.control.v1","limits":{"max_message_bytes":65536},"carriers":[{"carrier":"quic","port":1,"alpn":null}],"future":true}"#;
        assert_eq!(
            expect_welcome(text).unwrap().limits.max_message_bytes,
            65536
        );
    }

    #[test]
    fn unknown_message_type_is_kept() {
        match decode_server_message(r#"{"type":"novel"}"#).unwrap() {
            ServerMessage::Unknown(kind) => assert_eq!(kind, "novel"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn unknown_error_code_is_preserved() {
        let text = r#"{"type":"response","id":"1","seq":0,"error":{"code":"brand_new","message":"m","status":409}}"#;
        let ServerMessage::Response(response) = decode_server_message(text).unwrap() else {
            panic!("not a response");
        };
        let error = response.error.unwrap();
        assert_eq!(error.code.as_str(), "brand_new");
        assert!(error.is_conflict());
    }

    #[test]
    fn session_event_unwraps() {
        let payload: EventPayload = serde_json::from_str(
            r#"{"type":"session_event","payload":{"session_id":"session:a","event":{"type":"session_view_changed","payload":{"revision":9}}}}"#,
        )
        .unwrap();
        let (session, event) = payload.session_event().unwrap();
        assert_eq!(session, "session:a");
        assert_eq!(event.view_revision(), Some(9));
    }
}
