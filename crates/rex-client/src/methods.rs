//! Typed method calls for API revision 18.
//!
//! Field names follow the API. Only the methods a layout-mirroring client
//! needs are wrapped; [`ControlConnection::call_value`] reaches the rest.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::control::{ControlConnection, Reply};
use crate::error::{ErrorCode, RexError};
use crate::handshake::DataTicket;
use crate::view::SessionView;

/// The flavor of an interactive shell terminal.
pub const SHELL_FLAVOR: &str = "com.superlogical.terminal.shell";
const TERMINAL: &str = "com.superlogical.terminal";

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
        }
    }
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
            }),
        };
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
}
