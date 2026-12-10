//! Data connection handshake messages. Integers are little-endian.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;

use crate::error::RexError;

const HELLO: u8 = 0x01;
const RESUME: u8 = 0x02;
const WELCOME: u8 = 0x81;
const REJECT: u8 = 0x82;
/// A WELCOME is always exactly this long.
pub const WELCOME_LEN: usize = 32;

/// A single-use ticket from `data.connect`. Never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct DataTicket([u8; 16]);

impl DataTicket {
    /// Decodes the 22-character unpadded base64url ticket.
    pub fn from_base64url(text: &str) -> Result<Self, RexError> {
        let bytes = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|_| RexError::Protocol("data ticket is not base64url".into()))?;
        let bytes: [u8; 16] = bytes
            .try_into()
            .map_err(|_| RexError::Protocol("data ticket is not 16 bytes".into()))?;
        Ok(Self(bytes))
    }

    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl<'de> Deserialize<'de> for DataTicket {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_base64url(&text).map_err(serde::de::Error::custom)
    }
}

impl fmt::Debug for DataTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataTicket(<redacted>)")
    }
}

/// The token that resumes a data stream. Each WELCOME brings a new one.
#[derive(Clone, PartialEq, Eq)]
pub struct StreamToken([u8; 16]);

impl StreamToken {
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Debug for StreamToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StreamToken(<redacted>)")
    }
}

/// `0x01` and the ticket.
pub fn encode_hello(ticket: &DataTicket) -> [u8; 17] {
    let mut out = [0u8; 17];
    out[0] = HELLO;
    out[1..].copy_from_slice(&ticket.0);
    out
}

/// `0x02`, the stream token, and the bytes received so far.
pub fn encode_resume(token: &StreamToken, received: u64) -> [u8; 25] {
    let mut out = [0u8; 25];
    out[0] = RESUME;
    out[1..17].copy_from_slice(&token.0);
    out[17..].copy_from_slice(&received.to_le_bytes());
    out
}

/// Why the server refused a data handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RejectReason {
    /// Unknown, expired, used, or foreign ticket or token, or no session.
    InvalidCredential,
    /// This client already has a connection to that data source.
    AlreadyConnected,
    /// The stream is gone, or a RESUME counted fewer bytes than were sent.
    Unavailable,
    /// A limit would be passed; try later.
    LimitReached,
    /// Malformed or late handshake, or a RESUME counted too many bytes.
    Malformed,
    /// The server failed.
    ServerFailure,
    /// The ticket was issued for another subprotocol.
    WrongSubprotocol,
    /// A reason this client doesn't know; treated as a failure.
    Other(u8),
}

impl RejectReason {
    pub fn from_byte(byte: u8) -> Self {
        match byte {
            0x01 => Self::InvalidCredential,
            0x02 => Self::AlreadyConnected,
            0x03 => Self::Unavailable,
            0x04 => Self::LimitReached,
            0x05 => Self::Malformed,
            0x06 => Self::ServerFailure,
            0x07 => Self::WrongSubprotocol,
            other => Self::Other(other),
        }
    }

    pub fn to_byte(self) -> u8 {
        match self {
            Self::InvalidCredential => 0x01,
            Self::AlreadyConnected => 0x02,
            Self::Unavailable => 0x03,
            Self::LimitReached => 0x04,
            Self::Malformed => 0x05,
            Self::ServerFailure => 0x06,
            Self::WrongSubprotocol => 0x07,
            Self::Other(byte) => byte,
        }
    }
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidCredential => "ticket or token not accepted",
            Self::AlreadyConnected => "already connected to this block",
            Self::Unavailable => "stream unavailable",
            Self::LimitReached => "limit reached",
            Self::Malformed => "malformed handshake",
            Self::ServerFailure => "server failure",
            Self::WrongSubprotocol => "wrong subprotocol",
            Self::Other(byte) => return write!(f, "reason 0x{byte:02x}"),
        };
        f.write_str(text)
    }
}

/// The server's answer to HELLO or RESUME.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandshakeReply {
    Welcome {
        token: StreamToken,
        /// How long the server keeps the stream for a resume.
        retention_ms: u32,
        /// Marks Rex's own in-band messages. Never zero.
        nonce: u64,
    },
    Reject(RejectReason),
}

/// Decodes a WELCOME or REJECT.
pub fn decode_reply(bytes: &[u8]) -> Result<HandshakeReply, RexError> {
    match bytes.first() {
        Some(&WELCOME) => {
            if bytes.len() != WELCOME_LEN {
                return Err(RexError::Protocol(format!(
                    "WELCOME is {} bytes, expected {WELCOME_LEN}",
                    bytes.len()
                )));
            }
            if bytes[17..20] != [0, 0, 0] {
                return Err(RexError::Protocol("WELCOME padding is not zero".into()));
            }
            let token: [u8; 16] = bytes[1..17].try_into().expect("16 bytes");
            let retention_ms = u32::from_le_bytes(bytes[20..24].try_into().expect("4 bytes"));
            let nonce = u64::from_le_bytes(bytes[24..32].try_into().expect("8 bytes"));
            if nonce == 0 {
                return Err(RexError::Protocol("WELCOME nonce is zero".into()));
            }
            Ok(HandshakeReply::Welcome {
                token: StreamToken(token),
                retention_ms,
                nonce,
            })
        }
        Some(&REJECT) if bytes.len() >= 2 => {
            Ok(HandshakeReply::Reject(RejectReason::from_byte(bytes[1])))
        }
        _ => Err(RexError::Protocol(
            "unrecognized data handshake reply".into(),
        )),
    }
}

/// Encodes a WELCOME; the test kit uses it to play the server.
pub fn encode_welcome(token: &StreamToken, retention_ms: u32, nonce: u64) -> [u8; WELCOME_LEN] {
    let mut out = [0u8; WELCOME_LEN];
    out[0] = WELCOME;
    out[1..17].copy_from_slice(&token.0);
    out[20..24].copy_from_slice(&retention_ms.to_le_bytes());
    out[24..32].copy_from_slice(&nonce.to_le_bytes());
    out
}

/// Encodes a REJECT.
pub fn encode_reject(reason: RejectReason) -> [u8; 2] {
    [REJECT, reason.to_byte()]
}

/// Parses a HELLO or RESUME as the server sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientHandshake {
    Hello([u8; 16]),
    Resume { token: [u8; 16], received: u64 },
}

/// Decodes a client handshake, ignoring trailing bytes as the server does.
pub fn decode_client_handshake(bytes: &[u8]) -> Option<ClientHandshake> {
    match *bytes.first()? {
        HELLO if bytes.len() >= 17 => Some(ClientHandshake::Hello(bytes[1..17].try_into().ok()?)),
        RESUME if bytes.len() >= 25 => Some(ClientHandshake::Resume {
            token: bytes[1..17].try_into().ok()?,
            received: u64::from_le_bytes(bytes[17..25].try_into().ok()?),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_layout() {
        let ticket = DataTicket::from_bytes([7; 16]);
        let bytes = encode_hello(&ticket);
        assert_eq!(bytes[0], 0x01);
        assert_eq!(&bytes[1..], &[7; 16]);
    }

    #[test]
    fn resume_layout_is_little_endian() {
        let bytes = encode_resume(&StreamToken::from_bytes([9; 16]), 0x0102_0304_0506_0708);
        assert_eq!(bytes.len(), 25);
        assert_eq!(bytes[0], 0x02);
        assert_eq!(&bytes[17..], &[8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn welcome_round_trips() {
        let token = StreamToken::from_bytes([3; 16]);
        let bytes = encode_welcome(&token, 60_000, 42);
        assert_eq!(
            decode_reply(&bytes).unwrap(),
            HandshakeReply::Welcome {
                token,
                retention_ms: 60_000,
                nonce: 42
            }
        );
    }

    #[test]
    fn welcome_with_wrong_length_or_zero_nonce_fails() {
        let bytes = encode_welcome(&StreamToken::from_bytes([3; 16]), 1, 1);
        assert!(decode_reply(&bytes[..31]).is_err());
        let zero = encode_welcome(&StreamToken::from_bytes([3; 16]), 1, 0);
        assert!(decode_reply(&zero).is_err());
    }

    #[test]
    fn reject_reasons_map() {
        for byte in 1..=7u8 {
            let HandshakeReply::Reject(reason) = decode_reply(&[0x82, byte]).unwrap() else {
                panic!("not a reject")
            };
            assert!(!matches!(reason, RejectReason::Other(_)));
            assert_eq!(reason.to_byte(), byte);
        }
        assert_eq!(
            decode_reply(&[0x82, 0x40]).unwrap(),
            HandshakeReply::Reject(RejectReason::Other(0x40))
        );
    }

    #[test]
    fn ticket_decodes_base64url_and_stays_secret() {
        let ticket = DataTicket::from_base64url("AAECAwQFBgcICQoLDA0ODw").unwrap();
        assert_eq!(
            encode_hello(&ticket)[1..],
            (0u8..16).collect::<Vec<_>>()[..]
        );
        assert!(!format!("{ticket:?}").contains("AAEC"));
        assert!(DataTicket::from_base64url("short").is_err());
    }
}
