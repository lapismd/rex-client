//! A block's terminal stream over a data connection.
//!
//! The stream starts with a Ghostty snapshot, which is checked and dropped,
//! followed by program output with Rex's in-band messages extracted. Every
//! stream byte consumed after the WELCOME is counted, so a dropped connection
//! can be resumed with an exact RESUME, as rex-rune (MIT) does.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

use crate::apc::{ApcFilter, ApcItem, RexMessage};
use crate::error::RexError;
use crate::handshake::{
    DataTicket, HandshakeReply, StreamToken, decode_reply, encode_hello, encode_resume,
};
use crate::snapshot::SnapshotSkipper;
use crate::transport::{RexSocket, RexTransport, open_websocket};
use crate::{DATA_PATH, TERMINAL_SUBPROTOCOL};

/// Each data message holds at most 64 KiB.
const MAX_DATA_MESSAGE: usize = 64 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// What a terminal stream produced, in stream order.
#[derive(Clone, Debug, PartialEq)]
pub enum StreamEvent {
    /// The snapshot has passed; live output follows. Sent once per stream.
    SnapshotComplete,
    Output(Vec<u8>),
    Message(RexMessage),
}

/// How a data connection ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StreamEnd {
    /// Close 1000: the stream ended.
    Ended,
    /// Close 4000: the block closed. Don't reconnect.
    BlockClosed,
    /// Close 1013: start a new stream with a new ticket.
    ReconnectRequired,
    /// Close 1008 after the WELCOME (`data provider unavailable`): the block
    /// has no data source with that `data_ref_id`, or not for this
    /// subprotocol. Retrying the same request won't help.
    Unavailable { reason: String },
    /// Any other close, or a drop. The stream waits for a RESUME.
    Dropped { code: u16, reason: String },
    /// The stream broke the protocol, such as a corrupt snapshot. Start over
    /// with a new ticket.
    Failed { reason: String },
}

impl StreamEnd {
    fn from_close(frame: Option<CloseFrame>) -> Self {
        let Some(frame) = frame else {
            return Self::Dropped {
                code: 1005,
                reason: String::new(),
            };
        };
        match u16::from(frame.code) {
            1000 => Self::Ended,
            4000 => Self::BlockClosed,
            1013 => Self::ReconnectRequired,
            1008 => Self::Unavailable {
                reason: frame.reason.to_string(),
            },
            code => Self::Dropped {
                code,
                reason: frame.reason.to_string(),
            },
        }
    }

    /// Whether [`TerminalStream::resume`] may continue the stream.
    pub fn resumable(&self) -> bool {
        matches!(self, Self::Dropped { .. })
    }
}

/// A terminal block's output stream.
pub struct TerminalStream {
    transport: Arc<dyn RexTransport>,
    socket: Option<RexSocket>,
    token: StreamToken,
    nonce: u64,
    retention_ms: u32,
    received: u64,
    snapshot: SnapshotSkipper,
    apc: ApcFilter,
}

impl std::fmt::Debug for TerminalStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TerminalStream")
            .field("received", &self.received)
            .field("retention_ms", &self.retention_ms)
            .finish_non_exhaustive()
    }
}

impl TerminalStream {
    /// Opens a stream with a ticket from `data.connect`.
    pub async fn open(
        transport: Arc<dyn RexTransport>,
        ticket: &DataTicket,
    ) -> Result<Self, RexError> {
        let mut socket = connect(transport.as_ref()).await?;
        socket
            .send(Message::binary(encode_hello(ticket).to_vec()))
            .await?;
        let (token, retention_ms, nonce) = read_reply(&mut socket).await?;
        Ok(Self {
            transport,
            socket: Some(socket),
            token,
            nonce,
            retention_ms,
            received: 0,
            snapshot: SnapshotSkipper::new(),
            apc: ApcFilter::new(nonce),
        })
    }

    /// Stream bytes consumed so far, across every connection.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// How long the server keeps the stream for a resume.
    pub fn retention(&self) -> Duration {
        Duration::from_millis(u64::from(self.retention_ms))
    }

    /// Waits for the next output. Returns `Err(end)` when the connection
    /// ends; call [`Self::resume`] when the end is resumable.
    pub async fn next(&mut self) -> Result<Vec<StreamEvent>, StreamEnd> {
        loop {
            let Some(socket) = self.socket.as_mut() else {
                return Err(StreamEnd::Dropped {
                    code: 1006,
                    reason: "not connected".into(),
                });
            };
            match socket.next().await {
                Some(Ok(Message::Binary(bytes))) => match self.consume(&bytes) {
                    Ok(events) if events.is_empty() => continue,
                    Ok(events) => return Ok(events),
                    Err(error) => {
                        self.socket = None;
                        return Err(StreamEnd::Failed {
                            reason: error.to_string(),
                        });
                    }
                },
                Some(Ok(Message::Close(frame))) => {
                    self.socket = None;
                    return Err(StreamEnd::from_close(frame));
                }
                Some(Ok(Message::Ping(_))) => {
                    let _ = socket.flush().await;
                }
                Some(Ok(_)) => {}
                Some(Err(error)) => {
                    self.socket = None;
                    return Err(StreamEnd::Dropped {
                        code: 1006,
                        reason: error.to_string(),
                    });
                }
                None => {
                    self.socket = None;
                    return Err(StreamEnd::Dropped {
                        code: 1006,
                        reason: "connection dropped".into(),
                    });
                }
            }
        }
    }

    /// Processes one data message. Public so callers can replay recorded
    /// streams through the same path.
    pub fn consume(&mut self, bytes: &[u8]) -> Result<Vec<StreamEvent>, RexError> {
        if bytes.len() > MAX_DATA_MESSAGE {
            return Err(RexError::Protocol("data message above 64 KiB".into()));
        }
        let mut events = Vec::new();
        let mut rest = bytes;
        if !self.snapshot.done() {
            match self.snapshot.push(bytes)? {
                Some(end) => {
                    events.push(StreamEvent::SnapshotComplete);
                    rest = &bytes[end..];
                }
                None => rest = &[],
            }
        }
        if !rest.is_empty() {
            events.extend(self.apc.push(rest).into_iter().map(|item| match item {
                ApcItem::Output(bytes) => StreamEvent::Output(bytes),
                ApcItem::Message(message) => StreamEvent::Message(message),
            }));
        }
        self.received += bytes.len() as u64;
        Ok(events)
    }

    /// Continues the stream on a new connection with an exact byte count.
    pub async fn resume(&mut self) -> Result<(), RexError> {
        self.socket = None;
        let mut socket = connect(self.transport.as_ref()).await?;
        socket
            .send(Message::binary(
                encode_resume(&self.token, self.received).to_vec(),
            ))
            .await?;
        let (token, retention_ms, nonce) = read_reply(&mut socket).await?;
        if nonce != self.nonce {
            return Err(RexError::Protocol(
                "resumed stream has a different channel nonce".into(),
            ));
        }
        self.token = token;
        self.retention_ms = retention_ms;
        self.socket = Some(socket);
        Ok(())
    }

    /// Ends the stream with close 1000, so the server drops it.
    pub async fn close(mut self) {
        if let Some(mut socket) = self.socket.take() {
            let _ = socket
                .close(Some(CloseFrame {
                    code: CloseCode::Normal,
                    reason: "".into(),
                }))
                .await;
        }
    }
}

async fn connect(transport: &dyn RexTransport) -> Result<RexSocket, RexError> {
    tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        open_websocket(
            transport,
            DATA_PATH,
            TERMINAL_SUBPROTOCOL,
            MAX_DATA_MESSAGE + 1024,
        ),
    )
    .await
    .map_err(|_| RexError::Timeout("the data connection"))?
}

async fn read_reply(socket: &mut RexSocket) -> Result<(StreamToken, u32, u64), RexError> {
    let reply = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            match socket.next().await {
                Some(Ok(Message::Binary(bytes))) => return decode_reply(&bytes),
                Some(Ok(Message::Close(frame))) => {
                    return Err(RexError::Closed {
                        code: frame.as_ref().map_or(1005, |frame| u16::from(frame.code)),
                        reason: frame
                            .map(|frame| frame.reason.to_string())
                            .unwrap_or_default(),
                    });
                }
                Some(Ok(Message::Text(_))) => {
                    return Err(RexError::Protocol("text frame on a data connection".into()));
                }
                Some(Ok(_)) => continue,
                Some(Err(error)) => return Err(error.into()),
                None => {
                    return Err(RexError::Closed {
                        code: 1006,
                        reason: "connection dropped during handshake".into(),
                    });
                }
            }
        }
    })
    .await
    .map_err(|_| RexError::Timeout("the data handshake reply"))??;
    match reply {
        HandshakeReply::Welcome {
            token,
            retention_ms,
            nonce,
        } => Ok((token, retention_ms, nonce)),
        HandshakeReply::Reject(reason) => Err(RexError::Rejected(reason)),
    }
}
