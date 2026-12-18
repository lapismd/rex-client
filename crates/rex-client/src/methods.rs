//! Typed method calls for API revision 18.
//!
//! Field names follow the API. Only the methods a layout-mirroring client
//! needs are wrapped; [`ControlConnection::call_value`] reaches the rest.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::control::{ControlConnection, Reply};
use crate::error::{ErrorCode, RexError};
use crate::handshake::DataTicket;
use crate::view::{Rect, SessionView};

/// The flavor of an interactive shell terminal.
pub const SHELL_FLAVOR: &str = "com.superlogical.terminal.shell";
const TERMINAL: &str = crate::protocol::TERMINAL_CREATOR;

/// How a split divides its space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SplitDirection {
    Horizontal,
    Vertical,
}

/// Which side of the anchor new blocks go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Before,
    After,
}

/// How to claim blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum OwnMode {
    /// Own them now.
    Take,
    /// Own only blocks nobody owns, and queue for the rest.
    Request,
}

/// Blocks to create and how to arrange them.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LayoutSpec {
    Block {
        flavor: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        /// Flavor options, such as `{"cwd": "/tmp"}` for a shell.
        #[serde(skip_serializing_if = "Option::is_none")]
        options: Option<Value>,
    },
    Split {
        direction: SplitDirection,
        #[serde(skip_serializing_if = "Option::is_none")]
        ratio: Option<f64>,
        before: Box<LayoutSpec>,
        after: Box<LayoutSpec>,
    },
}

impl LayoutSpec {
    /// One shell terminal.
    pub fn shell() -> Self {
        Self::Block {
            flavor: SHELL_FLAVOR.into(),
            label: None,
            options: None,
        }
    }

    /// One interactive terminal using the host's chosen shell. Keep arguments
    /// separate from the executable and leave unspecified Rex defaults alone.
    pub fn shell_with(cwd: Option<&str>, shell: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut options = json!({ "shell": shell });
        if let Some(cwd) = cwd {
            options["cwd"] = cwd.into();
        }
        if !args.is_empty() {
            options["args"] = json!(args);
        }
        if !env.is_empty() {
            options["env"] = Value::Object(
                env.iter()
                    .map(|&(name, value)| (name.into(), value.into()))
                    .collect(),
            );
        }
        Self::Block {
            flavor: SHELL_FLAVOR.into(),
            label: None,
            options: Some(options),
        }
    }

    /// One shell terminal that starts in `cwd`.
    pub fn shell_in(cwd: impl Into<String>) -> Self {
        Self::Block {
            flavor: SHELL_FLAVOR.into(),
            label: None,
            options: Some(json!({ "cwd": cwd.into() })),
        }
    }
}

/// How a floating layer is presented.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LayerState {
    Normal,
    Minimized,
}

/// Checks that bounds fit inside the window, as the server requires, and
/// encodes them as `[x, y, w, h]`.
fn bounds(rect: Rect) -> Result<[f64; 4], RexError> {
    let Rect { x, y, w, h } = rect;
    let fits = [x, y, w, h].iter().all(|value| value.is_finite())
        && x >= 0.0
        && y >= 0.0
        && w > 0.0
        && h > 0.0
        && x + w <= 1.0 + f64::EPSILON
        && y + h <= 1.0 + f64::EPSILON;
    if fits {
        Ok([x, y, w, h])
    } else {
        Err(RexError::Protocol(
            "layer bounds must fit inside the window".into(),
        ))
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct MoveBlock {
    pub session_id: String,
    pub block_id: String,
    pub anchor_block_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<SplitDirection>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub side: Option<Side>,
    /// Strictly between 0 and 1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct MovedBlock {
    #[serde(default)]
    pub created_split_id: Option<String>,
    #[serde(default)]
    pub removed_split_id: Option<String>,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct FloatedBlock {
    #[serde(default)]
    pub layer_id: Option<String>,
    pub revision: u64,
}

/// A client attached to a session. Principal details are not decoded.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SessionClient {
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub connection_state: Option<String>,
}

#[derive(Deserialize)]
struct SessionClients {
    #[serde(default)]
    clients: Option<Vec<SessionClient>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub label: String,
}

#[derive(Deserialize)]
struct SessionList {
    #[serde(default)]
    sessions: Option<Vec<SessionSummary>>,
}

#[derive(Clone, Debug, Serialize)]
pub struct InitialWindow {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_label: Option<String>,
    pub layout: LayoutSpec,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CreateSession {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub initial_windows: Vec<InitialWindow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CreatedWindow {
    pub window_id: String,
    #[serde(default)]
    pub block_ids: Option<Vec<String>>,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct CreatedSession {
    pub session_id: String,
    #[serde(default)]
    pub initial_windows: Option<Vec<CreatedWindow>>,
}

/// The result of `session.attach`.
#[derive(Clone, Debug, PartialEq)]
pub struct Attached {
    pub client_id: String,
    pub view: SessionView,
}

#[derive(Clone, Debug, Serialize)]
pub struct NewWindow {
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_label: Option<String>,
    pub layout: LayoutSpec,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub focus: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NewWindowResult {
    pub window_id: String,
    #[serde(default)]
    pub block_ids: Option<Vec<String>>,
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct NewSplit {
    pub session_id: String,
    /// A block or split ID; `None` splits the focused block.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_id: Option<String>,
    pub direction: SplitDirection,
    pub side: Side,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ratio: Option<f64>,
    pub layout: LayoutSpec,
    pub focus: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct NewSplitResult {
    #[serde(default)]
    pub anchor_id: Option<String>,
    #[serde(default)]
    pub block_ids: Option<Vec<String>>,
    #[serde(default)]
    pub split_ids: Option<Vec<String>>,
    pub revision: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResizePane {
    pub session_id: String,
    pub direction: SplitDirection,
    pub before_block_id: String,
    pub after_block_id: String,
    /// Strictly between 0 and 1.
    pub ratio: f64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TransferredWindow {
    pub revision: u64,
    pub to_revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Revision {
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ZoomResult {
    #[serde(default)]
    pub block_id: Option<String>,
    pub zoomed: bool,
    pub revision: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct BlockOwner {
    #[serde(default)]
    pub block_id: Option<String>,
    #[serde(default)]
    pub owner: Option<String>,
}

#[derive(Deserialize)]
struct Owners {
    #[serde(default)]
    blocks: Option<Vec<BlockOwner>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ClosedBlock {
    pub block_id: String,
    pub revision: u64,
}

/// What `data.connect` returned.
#[derive(Debug, Deserialize)]
pub struct Ticket {
    pub ticket: DataTicket,
    pub expires_in_ms: u64,
}

/// The parts of `server.status` a client uses.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ServerStatus {
    pub pid: u64,
    pub instance_id: String,
    #[serde(default)]
    pub host_id: Option<String>,
    pub session_count: u64,
    #[serde(default)]
    pub api_revision: u32,
    #[serde(default)]
    pub api_min_revision: u32,
}

/// A terminal's grid as `terminal.size` reports it. Cell pixel sizes and
/// per-client requests are ignored.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TerminalSize {
    pub columns: u16,
    pub rows: u16,
    /// The client whose size the terminal uses; `None` when nobody owns it.
    #[serde(default)]
    pub owner: Option<String>,
}

/// A process as `terminal.process` and `process_changed` describe it. Rex
/// never sends a process's other arguments; `argv0` is cut to 256 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProcessInfo {
    pub pid: i64,
    #[serde(default)]
    pub user_id: Option<i64>,
    #[serde(default)]
    pub user: Option<String>,
    /// The executable's file name, such as `zsh`.
    pub name: String,
    /// The executable's absolute path, symlinks resolved.
    #[serde(default)]
    pub path: Option<String>,
    /// The path it was started through, before symlinks were resolved.
    #[serde(default)]
    pub invoked_path: Option<String>,
    #[serde(default)]
    pub argv0: Option<String>,
    /// For an interpreter such as node or python, the script it runs.
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

/// How a terminal's program exited.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProgramExit {
    /// `-1` when there is none, as when a signal ended it.
    pub exit_code: i64,
    #[serde(default)]
    pub error: Option<String>,
}

/// The result of `com.superlogical.terminal.process`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct TerminalProcess {
    /// `None` while the program runs.
    #[serde(default)]
    pub last_exit: Option<ProgramExit>,
    /// The process the terminal started, usually a shell (or `login`).
    #[serde(default)]
    pub child: Option<ProcessInfo>,
    /// The foreground process. For a wrapper such as `sudo`, the command it
    /// runs.
    #[serde(default)]
    pub foreground: Option<ProcessInfo>,
    /// The foreground process's ancestors, nearest first.
    #[serde(default, deserialize_with = "null_as_empty")]
    pub ancestors: Vec<ProcessInfo>,
    #[serde(default)]
    pub home: Option<String>,
}

/// The process that set a title or sent a status report. Compare `name` as
/// well as `pid`: process IDs are reused.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProcessOwner {
    pub pid: i64,
    pub name: String,
}

/// One OSC 7501 program status record. Each report replaces its record
/// whole. `state` and `kind` are kept as Rex sent them: a consumer treats an
/// unknown state as `idle` and an unknown kind as absent.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct ProgramStatusRecord {
    /// Slash-separated path, as in `build/test`; `None` for the root record.
    #[serde(default)]
    pub id: Option<String>,
    pub state: String,
    #[serde(default)]
    pub kind: Option<String>,
    /// Percent; Rex allows up to 255 on the wire.
    #[serde(default)]
    pub progress: Option<u16>,
    #[serde(default)]
    pub app: Option<String>,
    /// `app`, or the nearest parent record's.
    #[serde(default)]
    pub effective_app: Option<String>,
    /// Program-supplied plain text.
    #[serde(default)]
    pub title: Option<String>,
    /// Program-supplied plain text, one line.
    #[serde(default)]
    pub msg: Option<String>,
    /// RFC 3339, by the server's clock.
    pub updated_at: String,
    #[serde(default)]
    pub owner: Option<ProcessOwner>,
}

#[derive(Deserialize)]
struct ProgramStatusList {
    #[serde(default)]
    records: Vec<ProgramStatusRecord>,
}

/// The result of `com.superlogical.terminal.title`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct TerminalTitle {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub owner: Option<ProcessOwner>,
}

fn null_as_empty<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

/// Which events `session.attach_all` subscribes the connection to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EventScope {
    /// Session lifecycle only.
    Session,
    /// Every session's events, including block events, without attaching.
    All,
}

#[derive(Deserialize)]
struct BytesWritten {
    bytes_written: u64,
}

#[derive(Deserialize)]
struct Formatted {
    content: String,
    #[serde(default)]
    id: Option<u64>,
}

#[derive(Deserialize)]
struct BlobPart {
    id: u64,
    data: String,
    eof: bool,
}

/// The `vt` format arguments that redraw a screen with its state.
fn vt_format_args(max_bytes: Option<u64>) -> Value {
    let mut args = json!({
        "format": "vt",
        "extra_charsets": true,
        "extra_cursor": true,
        "extra_hyperlink": true,
        "extra_keyboard": true,
        "extra_kitty_keyboard": true,
        "extra_modes": true,
        "extra_palette": true,
        "extra_protection": true,
        "extra_scrolling_region": true,
        "extra_style": true,
        "extra_tabstops": true,
    });
    if let Some(max_bytes) = max_bytes {
        args["max_bytes"] = json!(max_bytes);
    }
    args
}

/// Largest part `format` and `blob_read` return.
const PART_BYTES: u64 = 960 * 1024;

impl ControlConnection {
    pub async fn server_status(&self) -> Result<ServerStatus, RexError> {
        Ok(self.call("server.status", &json!({})).await?.value)
    }

    pub async fn session_list(&self) -> Result<Vec<SessionSummary>, RexError> {
        let list: SessionList = self.call("session.list", &json!({})).await?.value;
        Ok(list.sessions.unwrap_or_default())
    }

    /// Lets the connection call methods on every session without joining any,
    /// receiving session-scope events, and returns the session snapshot.
    pub async fn session_attach_all(&self) -> Result<Vec<SessionSummary>, RexError> {
        self.session_attach_all_scoped(EventScope::Session).await
    }

    /// [`Self::session_attach_all`] with an explicit event scope. With
    /// [`EventScope::All`] the connection also receives every session's block
    /// events, such as `process_changed`, without `session.attach`.
    pub async fn session_attach_all_scoped(
        &self,
        scope: EventScope,
    ) -> Result<Vec<SessionSummary>, RexError> {
        let list: SessionList = self
            .call("session.attach_all", &json!({ "event_scope": scope }))
            .await?
            .value;
        Ok(list.sessions.unwrap_or_default())
    }

    pub async fn session_create(&self, args: &CreateSession) -> Result<CreatedSession, RexError> {
        Ok(self.call("session.create", args).await?.value)
    }

    /// Attaches and returns the view with the response `seq` for merging.
    pub async fn session_attach(&self, session_id: &str) -> Result<Reply<Attached>, RexError> {
        let reply = self
            .call_value("session.attach", json!({ "session_id": session_id }))
            .await?;
        let client_id = reply
            .value
            .get("client_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let view = SessionView::decode(reply.value.get("view").cloned().unwrap_or(Value::Null))?;
        Ok(Reply {
            seq: reply.seq,
            value: Attached { client_id, view },
        })
    }

    pub async fn session_detach(&self, session_id: &str) -> Result<(), RexError> {
        self.call_value("session.detach", json!({ "session_id": session_id }))
            .await?;
        Ok(())
    }

    pub async fn session_view(&self, session_id: &str) -> Result<Reply<SessionView>, RexError> {
        let reply = self
            .call_value("session.view", json!({ "session_id": session_id }))
            .await?;
        Ok(Reply {
            seq: reply.seq,
            value: SessionView::decode(reply.value)?,
        })
    }

    pub async fn session_new_window(&self, args: &NewWindow) -> Result<NewWindowResult, RexError> {
        Ok(self.call("session.new_window", args).await?.value)
    }

    /// Reorder a window without changing focus. No anchor places it last.
    pub async fn session_move_window(
        &self,
        session_id: &str,
        window_id: &str,
        before_window_id: Option<&str>,
    ) -> Result<u64, RexError> {
        let mut args = json!({"session_id":session_id, "window_id":window_id});
        if let Some(anchor) = before_window_id {
            args["before_window_id"] = json!(anchor);
        }
        let result: Revision = self.call("session.move_window", &args).await?.value;
        Ok(result.revision)
    }

    /// Transfer a running window and its blocks without recreating either.
    pub async fn session_transfer_window(
        &self,
        session_id: &str,
        window_id: &str,
        to_session_id: &str,
        before_window_id: Option<&str>,
        focus: bool,
    ) -> Result<TransferredWindow, RexError> {
        let mut args = json!({"session_id":session_id, "window_id":window_id, "to_session_id":to_session_id, "focus":focus});
        if let Some(anchor) = before_window_id {
            args["before_window_id"] = json!(anchor);
        }
        Ok(self.call("session.transfer_window", &args).await?.value)
    }

    pub async fn session_close_window(
        &self,
        session_id: &str,
        window_id: &str,
    ) -> Result<u64, RexError> {
        let result: Revision = self
            .call(
                "session.close_window",
                &json!({ "session_id": session_id, "window_id": window_id }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    /// Rename a session. Rex trims the label; an empty label restores the
    /// name it chose when it created the session.
    pub async fn session_set_label(&self, session_id: &str, label: &str) -> Result<u64, RexError> {
        check_label(label)?;
        let result: Revision = self
            .call(
                "session.set_label",
                &json!({ "session_id": session_id, "label": label }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    /// Rename a window. Rex trims the label; an empty label restores a
    /// default made from the window's ID.
    pub async fn session_set_window_label(
        &self,
        session_id: &str,
        window_id: &str,
        label: &str,
    ) -> Result<u64, RexError> {
        check_label(label)?;
        let result: Revision = self
            .call(
                "session.set_window_label",
                &json!({ "session_id": session_id, "window_id": window_id, "label": label }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    pub async fn session_new_split(&self, args: &NewSplit) -> Result<NewSplitResult, RexError> {
        Ok(self.call("session.new_split", args).await?.value)
    }

    pub async fn session_resize_pane(&self, args: &ResizePane) -> Result<u64, RexError> {
        if !(args.ratio > 0.0 && args.ratio < 1.0) {
            return Err(RexError::Protocol(
                "resize ratio must be between 0 and 1".into(),
            ));
        }
        let result: Revision = self.call("session.resize_pane", args).await?.value;
        Ok(result.revision)
    }

    pub async fn session_focus_block(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<u64, RexError> {
        let result: Revision = self
            .call(
                "session.focus_block",
                &json!({ "session_id": session_id, "block_id": block_id }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    pub async fn session_focus_window(
        &self,
        session_id: &str,
        window_id: &str,
    ) -> Result<u64, RexError> {
        let result: Revision = self
            .call(
                "session.focus_window",
                &json!({ "session_id": session_id, "window_id": window_id }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    /// Zooms (`Some(true)`), restores (`Some(false)`), or toggles a block.
    pub async fn session_zoom_block(
        &self,
        session_id: &str,
        block_id: &str,
        zoom: Option<bool>,
    ) -> Result<ZoomResult, RexError> {
        let mut args = json!({ "session_id": session_id, "block_id": block_id });
        if let Some(zoom) = zoom {
            args["zoom"] = json!(zoom);
        }
        Ok(self.call("session.zoom_block", &args).await?.value)
    }

    pub async fn session_own_block(
        &self,
        session_id: &str,
        block_ids: &[String],
        mode: OwnMode,
    ) -> Result<Vec<BlockOwner>, RexError> {
        let owners: Owners = self
            .call(
                "session.own_block",
                &json!({ "session_id": session_id, "block_ids": block_ids, "mode": mode }),
            )
            .await?
            .value;
        Ok(owners.blocks.unwrap_or_default())
    }

    pub async fn session_disown_block(
        &self,
        session_id: &str,
        block_ids: &[String],
    ) -> Result<Vec<BlockOwner>, RexError> {
        let owners: Owners = self
            .call(
                "session.disown_block",
                &json!({ "session_id": session_id, "block_ids": block_ids }),
            )
            .await?
            .value;
        Ok(owners.blocks.unwrap_or_default())
    }

    /// Clients attached to a session with `session.attach` or `bootstrap`.
    pub async fn session_list_clients(
        &self,
        session_id: &str,
    ) -> Result<Vec<SessionClient>, RexError> {
        let clients: SessionClients = self
            .call("session.list_clients", &json!({ "session_id": session_id }))
            .await?
            .value;
        Ok(clients.clients.unwrap_or_default())
    }

    /// Moves a tiled block into a new floating layer at `bounds`.
    pub async fn session_float_block(
        &self,
        session_id: &str,
        block_id: &str,
        rect: Rect,
    ) -> Result<FloatedBlock, RexError> {
        let bounds = bounds(rect)?;
        Ok(self
            .call(
                "session.float_block",
                &json!({ "session_id": session_id, "block_id": block_id, "bounds": bounds }),
            )
            .await?
            .value)
    }

    /// Moves a block, from any layer or window, into a new split beside an
    /// anchor block.
    pub async fn session_move_block(&self, args: &MoveBlock) -> Result<MovedBlock, RexError> {
        if args
            .ratio
            .is_some_and(|ratio| !(ratio > 0.0 && ratio < 1.0))
        {
            return Err(RexError::Protocol(
                "move ratio must be between 0 and 1".into(),
            ));
        }
        Ok(self.call("session.move_block", args).await?.value)
    }

    /// Moves or resizes a floating layer.
    pub async fn session_resize_layer(
        &self,
        session_id: &str,
        layer_id: &str,
        rect: Rect,
    ) -> Result<u64, RexError> {
        let bounds = bounds(rect)?;
        let result: Revision = self
            .call(
                "session.resize_layer",
                &json!({ "session_id": session_id, "layer_id": layer_id, "bounds": bounds }),
            )
            .await?
            .value;
        Ok(result.revision)
    }

    /// Minimizes a floating layer or returns it to normal. `focus` also
    /// raises and focuses a normal layer.
    pub async fn session_set_layer_state(
        &self,
        session_id: &str,
        layer_id: &str,
        state: LayerState,
        focus: bool,
    ) -> Result<u64, RexError> {
        if focus && state == LayerState::Minimized {
            return Err(RexError::Protocol(
                "a minimized layer cannot take focus".into(),
            ));
        }
        let mut args = json!({ "session_id": session_id, "layer_id": layer_id, "state": state });
        if focus {
            args["focus"] = json!(true);
        }
        let result: Revision = self.call("session.set_layer_state", &args).await?.value;
        Ok(result.revision)
    }

    /// Closes a block and ends its program.
    pub async fn block_close(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<ClosedBlock, RexError> {
        Ok(self
            .call(
                "block.close",
                &json!({ "session_id": session_id, "block_id": block_id }),
            )
            .await?
            .value)
    }

    /// A ticket for the block's terminal stream.
    pub async fn data_connect_terminal(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<Ticket, RexError> {
        Ok(self
            .call(
                "data.connect",
                &json!({
                    "session_id": session_id,
                    "block_id": block_id,
                    "data_ref_id": "terminal",
                    "subprotocol": crate::TERMINAL_SUBPROTOCOL,
                }),
            )
            .await?
            .value)
    }

    async fn terminal_call<R: serde::de::DeserializeOwned>(
        &self,
        method: &str,
        session_id: &str,
        block_id: &str,
        args: Value,
    ) -> Result<R, RexError> {
        Ok(self
            .call(
                &format!("{TERMINAL}.{method}"),
                &json!({ "session_id": session_id, "block_id": block_id, "args": args }),
            )
            .await?
            .value)
    }

    /// Types text into a terminal. Prefer [`crate::ordered::OrderedWriter`],
    /// which keeps writes to one block in order.
    pub async fn terminal_write(
        &self,
        session_id: &str,
        block_id: &str,
        data: &str,
    ) -> Result<u64, RexError> {
        let result: BytesWritten = self
            .terminal_call("write", session_id, block_id, json!({ "data": data }))
            .await?;
        Ok(result.bytes_written)
    }

    /// Requests a size. It applies at once only if this client owns the block
    /// or nobody does.
    pub async fn terminal_resize(
        &self,
        session_id: &str,
        block_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<(), RexError> {
        if cols == 0 || rows == 0 {
            return Err(RexError::Protocol(
                "terminal size must be at least 1x1".into(),
            ));
        }
        let _: Value = self
            .terminal_call(
                "resize",
                session_id,
                block_id,
                json!({ "columns": cols, "rows": rows }),
            )
            .await?;
        Ok(())
    }

    /// Calls a method a block provides through `block.method`, by its short
    /// name, and keeps the response `seq` for merging with block events.
    pub async fn block_method<R: serde::de::DeserializeOwned>(
        &self,
        session_id: &str,
        block_id: &str,
        method: &str,
        args: Value,
    ) -> Result<Reply<R>, RexError> {
        self.call(
            "block.method",
            &json!({
                "session_id": session_id,
                "block_id": block_id,
                "method": method,
                "args": args,
            }),
        )
        .await
    }

    /// The terminal's foreground process, its ancestors, and how its
    /// program exited. An older server answers `MethodNotFound`.
    pub async fn terminal_process(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<Reply<TerminalProcess>, RexError> {
        self.block_method(session_id, block_id, "process", json!({}))
            .await
    }

    /// Every OSC 7501 status record, root first and each parent before its
    /// children. An older server answers `MethodNotFound`.
    pub async fn terminal_program_status(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<Reply<Vec<ProgramStatusRecord>>, RexError> {
        let reply: Reply<ProgramStatusList> = self
            .block_method(session_id, block_id, "program_status", json!({}))
            .await?;
        Ok(Reply {
            seq: reply.seq,
            value: reply.value.records,
        })
    }

    /// The terminal's title and the process that set it.
    pub async fn terminal_title(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<Reply<TerminalTitle>, RexError> {
        self.block_method(session_id, block_id, "title", json!({}))
            .await
    }

    /// The terminal's current grid and the client that owns its size.
    pub async fn terminal_size(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<TerminalSize, RexError> {
        self.terminal_call("size", session_id, block_id, json!({}))
            .await
    }

    /// The screen and scrollback as escape sequences that redraw it, paging
    /// through `blob_read` when it doesn't fit in one reply.
    pub async fn terminal_format_vt(
        &self,
        session_id: &str,
        block_id: &str,
    ) -> Result<String, RexError> {
        match self
            .terminal_call::<Formatted>("format", session_id, block_id, vt_format_args(None))
            .await
        {
            Ok(formatted) if formatted.id.is_none() => return Ok(formatted.content),
            Ok(_) => {}
            Err(RexError::Server(error)) if error.code == ErrorCode::TooLarge => {}
            Err(error) => return Err(error),
        }
        let first: Formatted = self
            .terminal_call(
                "format",
                session_id,
                block_id,
                vt_format_args(Some(PART_BYTES)),
            )
            .await?;
        let mut content = first.content;
        let Some(mut id) = first.id else {
            return Ok(content);
        };
        loop {
            let part: BlobPart = self
                .terminal_call(
                    "blob_read",
                    session_id,
                    block_id,
                    json!({ "id": id, "offset": content.len(), "max_bytes": PART_BYTES }),
                )
                .await?;
            id = part.id;
            if part.data.is_empty() && !part.eof {
                return Err(RexError::Protocol("blob_read made no progress".into()));
            }
            content.push_str(&part.data);
            if part.eof {
                return Ok(content);
            }
        }
    }
}

/// Rex rejects labels over 128 characters or with control characters, after
/// trimming; reject them before sending.
fn check_label(label: &str) -> Result<(), RexError> {
    let label = label.trim();
    if label.chars().count() > 128 || label.chars().any(char::is_control) {
        return Err(RexError::Protocol(
            "label must be at most 128 characters without control characters".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_spec_matches_the_api_shape() {
        let layout = LayoutSpec::Split {
            direction: SplitDirection::Horizontal,
            ratio: None,
            before: Box::new(LayoutSpec::shell()),
            after: Box::new(LayoutSpec::Block {
                flavor: SHELL_FLAVOR.into(),
                label: Some("logs".into()),
                options: None,
            }),
        };
        assert_eq!(
            serde_json::to_value(LayoutSpec::shell_in("/tmp")).unwrap(),
            json!({"block": {"flavor": SHELL_FLAVOR, "options": {"cwd": "/tmp"}}})
        );
        assert_eq!(
            serde_json::to_value(&layout).unwrap(),
            json!({"split": {
                "direction": "horizontal",
                "before": {"block": {"flavor": SHELL_FLAVOR}},
                "after": {"block": {"flavor": SHELL_FLAVOR, "label": "logs"}}
            }})
        );
    }

    #[test]
    fn new_split_serializes_field_names() {
        let args = NewSplit {
            session_id: "session:s".into(),
            anchor_id: Some("block:1".into()),
            direction: SplitDirection::Vertical,
            side: Side::After,
            ratio: Some(0.3),
            layout: LayoutSpec::shell(),
            focus: true,
        };
        let value = serde_json::to_value(&args).unwrap();
        assert_eq!(value["direction"], "vertical");
        assert_eq!(value["side"], "after");
        assert_eq!(value["anchor_id"], "block:1");
    }

    #[test]
    fn bounds_must_fit_the_window() {
        let rect = |x, y, w, h| Rect { x, y, w, h };
        assert_eq!(
            bounds(rect(0.1, 0.2, 0.5, 0.4)).unwrap(),
            [0.1, 0.2, 0.5, 0.4]
        );
        assert!(bounds(rect(0.0, 0.0, 1.0, 1.0)).is_ok());
        for bad in [
            rect(-0.1, 0.0, 0.5, 0.5),
            rect(0.6, 0.0, 0.5, 0.5),
            rect(0.0, 0.0, 0.0, 0.5),
            rect(0.0, f64::NAN, 0.5, 0.5),
        ] {
            assert!(bounds(bad).is_err());
        }
    }
}
