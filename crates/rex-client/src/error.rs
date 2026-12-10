//! Errors returned by the client.

use std::fmt;

use serde::Deserialize;

use crate::handshake::RejectReason;

/// Everything that can go wrong talking to a Rex Server.
#[derive(Debug, thiserror::Error)]
pub enum RexError {
    /// The underlying byte stream failed.
    #[error("rex transport: {0}")]
    Io(#[from] std::io::Error),
    /// The WebSocket layer failed.
    #[error("rex websocket: {0}")]
    WebSocket(Box<tokio_tungstenite::tungstenite::Error>),
    /// The server sent something this client does not accept.
    #[error("rex protocol: {0}")]
    Protocol(String),
    /// A method call failed on the server.
    #[error("rex {0}")]
    Server(ServerError),
    /// The connection closed; pending requests fail with this.
    #[error("rex connection closed ({code}): {reason}")]
    Closed { code: u16, reason: String },
    /// An event arrived out of sequence, so state may be missing.
    #[error("rex event sequence gap: expected {expected}, received {received}")]
    SeqGap { expected: u64, received: u64 },
    /// A data handshake was refused.
    #[error("rex data stream rejected: {0}")]
    Rejected(RejectReason),
    /// The Ghostty snapshot at the head of a terminal stream was malformed.
    #[error("rex terminal snapshot: {0}")]
    Snapshot(String),
    /// A handshake or reply did not arrive in time.
    #[error("rex timed out waiting for {0}")]
    Timeout(&'static str),
}

impl From<tokio_tungstenite::tungstenite::Error> for RexError {
    fn from(error: tokio_tungstenite::tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(error))
    }
}

impl From<serde_json::Error> for RexError {
    fn from(error: serde_json::Error) -> Self {
        Self::Protocol(format!("invalid JSON: {error}"))
    }
}

impl RexError {
    /// The server error code, when this is a failed method call.
    pub fn code(&self) -> Option<&ErrorCode> {
        match self {
            Self::Server(error) => Some(&error.code),
            _ => None,
        }
    }
}

/// A method call's `error` object.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ServerError {
    pub code: ErrorCode,
    pub message: String,
    pub status: u16,
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.code, self.status, self.message)
    }
}

/// Error codes of API revision 18. Unknown codes are kept verbatim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    BadRequest,
    NotFound,
    MethodNotFound,
    SessionNotFound,
    Conflict,
    NotSupported,
    Refused,
    ClientUnavailable,
    TooLarge,
    RevisionTooLow,
    Timeout,
    Internal,
    Other(String),
}

impl ErrorCode {
    pub fn as_str(&self) -> &str {
        match self {
            Self::BadRequest => "bad_request",
            Self::NotFound => "not_found",
            Self::MethodNotFound => "method_not_found",
            Self::SessionNotFound => "session_not_found",
            Self::Conflict => "conflict",
            Self::NotSupported => "not_supported",
            Self::Refused => "refused",
            Self::ClientUnavailable => "client_unavailable",
            Self::TooLarge => "too_large",
            Self::RevisionTooLow => "revision_too_low",
            Self::Timeout => "timeout",
            Self::Internal => "internal",
            Self::Other(code) => code,
        }
    }

    fn parse(code: &str) -> Self {
        match code {
            "bad_request" => Self::BadRequest,
            "not_found" => Self::NotFound,
            "method_not_found" => Self::MethodNotFound,
            "session_not_found" => Self::SessionNotFound,
            "conflict" => Self::Conflict,
            "not_supported" => Self::NotSupported,
            "refused" => Self::Refused,
            "client_unavailable" => Self::ClientUnavailable,
            "too_large" => Self::TooLarge,
            "revision_too_low" => Self::RevisionTooLow,
            "timeout" => Self::Timeout,
            "internal" => Self::Internal,
            other => Self::Other(other.to_owned()),
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let code = String::deserialize(deserializer)?;
        Ok(Self::parse(&code))
    }
}

impl ServerError {
    /// Whether this is a "something named doesn't exist" failure, judged by
    /// status so codes added later are classified too.
    pub fn is_not_found(&self) -> bool {
        self.status == 404
    }

    /// Whether the request may succeed once state changes.
    pub fn is_conflict(&self) -> bool {
        self.status == 409
    }
}
