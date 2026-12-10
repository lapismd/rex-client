//! Unofficial client for the Rex terminal multiplexer.
//!
//! The crate speaks Rex's control protocol (`rex.control.v1`) and terminal
//! data protocol (`rex.data.terminal.v1`), pinned to API revision
//! [`API_REVISION`]. It is protocol only: rendering, session policy, and any
//! mapping into an application's own model belong to the caller.
//!
//! * [`control`] opens the control connection and calls methods; [`methods`]
//!   adds typed wrappers and [`ordered`] serializes terminal writes.
//! * [`stream`] opens a block's terminal stream, skipping the Ghostty
//!   snapshot ([`snapshot`]) and extracting in-band Rex messages ([`apc`]).
//! * [`view`] decodes `session.view` leniently.
//! * [`transport`] abstracts the byte stream; [`socket_path`] finds the local
//!   server.
#![forbid(unsafe_code)]

pub mod apc;
pub mod control;
pub mod error;
pub mod handshake;
pub mod methods;
pub mod ordered;
pub mod protocol;
pub mod snapshot;
pub mod socket_path;
pub mod stream;
#[cfg(feature = "testkit")]
pub mod testkit;
pub mod transport;
pub mod view;

pub use control::{ControlConnection, ControlEvent, ControlOptions, Reply};
pub use error::{ErrorCode, RexError, ServerError};
pub use protocol::{ClientInfo, ReconnectToken};
pub use stream::{StreamEnd, StreamEvent, TerminalStream};
pub use transport::{RexTransport, SocketPolicy, UnixTransport};
pub use view::SessionView;

/// The Rex control API revision this crate speaks.
pub const API_REVISION: u32 = 18;
/// WebSocket subprotocol of the control connection.
pub const CONTROL_SUBPROTOCOL: &str = "rex.control.v1";
/// WebSocket subprotocol of a terminal data stream.
pub const TERMINAL_SUBPROTOCOL: &str = "rex.data.terminal.v1";
/// HTTP path of the control connection.
pub const CONTROL_PATH: &str = "/api/control";
/// HTTP path of data connections.
pub const DATA_PATH: &str = "/api/data";
