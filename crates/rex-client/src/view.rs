//! Lenient decoding of `session.view`.
//!
//! Newer servers add fields and values. Unknown fields are ignored, unknown
//! layer kinds decode as floating, unknown layer states as normal, and unknown
//! split directions as horizontal, as the API asks clients to draw them.

use serde::Deserialize;
use serde_json::Value;

use crate::error::RexError;

/// A position as fractions of the window: `[x, y, w, h]`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
}

impl Rect {
    fn from_array(values: Option<[f64; 4]>) -> Self {
        let [x, y, w, h] = values.unwrap_or([0.0, 0.0, 1.0, 1.0]);
        Self { x, y, w, h }
    }
}

/// How a split divides its space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// `before` on the left, `after` on the right.
    Horizontal,
    /// `before` above `after`.
    Vertical,
}

impl Direction {
    fn parse(text: &str) -> Self {
        if text == "vertical" {
            Self::Vertical
        } else {
            Self::Horizontal
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Horizontal => "horizontal",
            Self::Vertical => "vertical",
        }
    }
}

/// A node of a layer's split tree.
#[derive(Clone, Debug, PartialEq)]
pub enum LayoutNode {
    Block {
        block_id: String,
        rect: Rect,
    },
    Split {
        split_id: Option<String>,
        direction: Direction,
        ratio: f64,
        before: Box<LayoutNode>,
        after: Box<LayoutNode>,
        rect: Rect,
    },
}

impl LayoutNode {
    /// Block IDs in layout order: each split's before side first.
    pub fn block_ids(&self) -> Vec<&str> {
        let mut ids = Vec::new();
        self.collect(&mut ids);
        ids
    }

    fn collect<'a>(&'a self, ids: &mut Vec<&'a str>) {
        match self {
            Self::Block { block_id, .. } => ids.push(block_id),
            Self::Split { before, after, .. } => {
                before.collect(ids);
                after.collect(ids);
            }
        }
    }

    /// The first block in layout order.
    pub fn first_block(&self) -> &str {
        match self {
            Self::Block { block_id, .. } => block_id,
            Self::Split { before, .. } => before.first_block(),
        }
    }

    pub fn rect(&self) -> Rect {
        match self {
            Self::Block { rect, .. } | Self::Split { rect, .. } => *rect,
        }
    }
}

/// Whether a layer fills the window or floats above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerKind {
    Tiled,
    Floating,
}

/// A block's description in a view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub block_id: String,
    pub label: Option<String>,
    pub creator_name: Option<String>,
    pub flavor: Option<String>,
    pub host_id: Option<String>,
    pub owner: Option<String>,
}

impl BlockInfo {
    /// Whether this block is a terminal.
    pub fn is_terminal(&self) -> bool {
        self.creator_name.as_deref() == Some("com.superlogical.terminal")
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Layer {
    pub layer_id: String,
    pub kind: LayerKind,
    pub bounds: Rect,
    pub minimized: bool,
    pub layout: Option<LayoutNode>,
    pub blocks: Vec<BlockInfo>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Window {
    pub window_id: String,
    pub label: Option<String>,
    pub focused_block_id: Option<String>,
    pub zoomed_block_id: Option<String>,
    /// Back to front; the first is normally the tiled layer.
    pub layers: Vec<Layer>,
}

impl Window {
    pub fn blocks(&self) -> impl Iterator<Item = &BlockInfo> {
        self.layers.iter().flat_map(|layer| layer.blocks.iter())
    }
}

/// A session's windows, layers, and blocks at one revision.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionView {
    pub revision: u64,
    pub session_id: String,
    pub label: Option<String>,
    pub active_window_id: Option<String>,
    /// In the order Rex.app shows them as tabs.
    pub windows: Vec<Window>,
}

impl SessionView {
    /// Decodes a `session.view` result or the `view` of `session.attach`.
    pub fn decode(value: Value) -> Result<Self, RexError> {
        let raw: RawView = serde_json::from_value(value)
            .map_err(|error| RexError::Protocol(format!("invalid session view: {error}")))?;
        raw.into_view()
    }

    /// Whether `revision` is newer than this view, so worth fetching.
    pub fn is_older_than(&self, revision: u64) -> bool {
        revision > self.revision
    }

    pub fn window(&self, window_id: &str) -> Option<&Window> {
        self.windows
            .iter()
            .find(|window| window.window_id == window_id)
    }

    /// Finds a block and the window holding it.
    pub fn block(&self, block_id: &str) -> Option<(&Window, &BlockInfo)> {
        self.windows.iter().find_map(|window| {
            window
                .blocks()
                .find(|block| block.block_id == block_id)
                .map(|block| (window, block))
        })
    }
}

#[derive(Deserialize)]
struct RawView {
    revision: u64,
    session_id: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    active_window_id: Option<String>,
    #[serde(default)]
    windows: Option<Vec<RawWindow>>,
}

#[derive(Deserialize)]
struct RawWindow {
    window_id: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    focused_block_id: Option<String>,
    #[serde(default)]
    zoomed_block_id: Option<String>,
    #[serde(default)]
    layers: Option<Vec<RawLayer>>,
}

#[derive(Deserialize)]
struct RawLayer {
    layer_id: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    bounds: Option<[f64; 4]>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    layout: Option<RawNode>,
    #[serde(default)]
    blocks: Option<Vec<RawBlock>>,
}

#[derive(Deserialize)]
struct RawNode {
    #[serde(default)]
    rect: Option<[f64; 4]>,
    #[serde(default)]
    block_id: Option<String>,
    #[serde(default)]
    split: Option<Box<RawSplit>>,
}

#[derive(Deserialize)]
struct RawSplit {
    #[serde(default)]
    split_id: Option<String>,
    #[serde(default)]
    direction: Option<String>,
    #[serde(default)]
    ratio: Option<f64>,
    before: RawNode,
    after: RawNode,
}

#[derive(Deserialize)]
struct RawBlock {
    block_id: Option<String>,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    creator_name: Option<String>,
    #[serde(default)]
    flavor: Option<String>,
    #[serde(default)]
    host_id: Option<String>,
    #[serde(default)]
    owner: Option<String>,
}

impl RawView {
    fn into_view(self) -> Result<SessionView, RexError> {
        let windows = self
            .windows
            .unwrap_or_default()
            .into_iter()
            .filter_map(|window| window.into_window().transpose())
            .collect::<Result<_, _>>()?;
        Ok(SessionView {
            revision: self.revision,
            session_id: self.session_id.unwrap_or_default(),
            label: self.label,
            active_window_id: self.active_window_id,
            windows,
        })
    }
}

impl RawWindow {
    fn into_window(self) -> Result<Option<Window>, RexError> {
        let Some(window_id) = self.window_id else {
            return Ok(None);
        };
        let layers = self
            .layers
            .unwrap_or_default()
            .into_iter()
            .filter_map(|layer| layer.into_layer().transpose())
            .collect::<Result<_, _>>()?;
        Ok(Some(Window {
            window_id,
            label: self.label,
            focused_block_id: self.focused_block_id,
            zoomed_block_id: self.zoomed_block_id,
            layers,
        }))
    }
}

impl RawLayer {
    fn into_layer(self) -> Result<Option<Layer>, RexError> {
        let Some(layer_id) = self.layer_id else {
            return Ok(None);
        };
        let kind = match self.kind.as_deref() {
            Some("tiled") => LayerKind::Tiled,
            _ => LayerKind::Floating,
        };
        Ok(Some(Layer {
            layer_id,
            kind,
            bounds: Rect::from_array(self.bounds),
            // Only a floating layer can be minimized; unknown states are normal.
            minimized: kind == LayerKind::Floating && self.state.as_deref() == Some("minimized"),
            layout: self.layout.map(RawNode::into_node).transpose()?,
            blocks: self
                .blocks
                .unwrap_or_default()
                .into_iter()
                .filter_map(|block| {
                    Some(BlockInfo {
                        block_id: block.block_id?,
                        label: block.label,
                        creator_name: block.creator_name,
                        flavor: block.flavor,
                        host_id: block.host_id,
                        owner: block.owner,
                    })
                })
                .collect(),
        }))
    }
}

impl RawNode {
    fn into_node(self) -> Result<LayoutNode, RexError> {
        let rect = Rect::from_array(self.rect);
        match (self.block_id, self.split) {
            (Some(block_id), _) => Ok(LayoutNode::Block { block_id, rect }),
            (None, Some(split)) => {
                let RawSplit {
                    split_id,
                    direction,
                    ratio,
                    before,
                    after,
                } = *split;
                Ok(LayoutNode::Split {
                    split_id,
                    direction: Direction::parse(direction.as_deref().unwrap_or("")),
                    ratio: ratio.unwrap_or(0.5).clamp(0.0, 1.0),
                    before: Box::new(before.into_node()?),
                    after: Box::new(after.into_node()?),
                    rect,
                })
            }
            (None, None) => Err(RexError::Protocol(
                "layout node has neither a block nor a split".into(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn documented_example() -> Value {
        json!({
          "revision": 7,
          "session_id": "session:s",
          "label": "work",
          "active_window_id": "window:w",
          "windows": [{
            "window_id": "window:w",
            "label": "editor",
            "focused_block_id": "block:1",
            "layers": [{
              "layer_id": "layer:t",
              "kind": "tiled",
              "bounds": [0, 0, 1, 1],
              "layout": {
                "rect": [0, 0, 1, 1],
                "split": {
                  "split_id": "split:a",
                  "direction": "horizontal",
                  "ratio": 0.5,
                  "before": {"rect": [0, 0, 0.5, 1], "block_id": "block:1"},
                  "after": {"rect": [0.5, 0, 0.5, 1], "block_id": "block:2"}
                }
              },
              "blocks": [
                {"block_id": "block:1", "label": "shell", "creator_name": "com.superlogical.terminal", "flavor": "com.superlogical.terminal.shell", "host_id": "h", "owner": "client:c"},
                {"block_id": "block:2", "label": "logs", "creator_name": "com.superlogical.terminal", "host_id": "h"}
              ]
            }]
          }]
        })
    }

    #[test]
    fn decodes_the_documented_example() {
        let view = SessionView::decode(documented_example()).unwrap();
        assert_eq!(view.revision, 7);
        let window = &view.windows[0];
        assert_eq!(window.label.as_deref(), Some("editor"));
        let layer = &window.layers[0];
        assert_eq!(layer.kind, LayerKind::Tiled);
        let layout = layer.layout.as_ref().unwrap();
        assert_eq!(layout.block_ids(), vec!["block:1", "block:2"]);
        let LayoutNode::Split {
            direction, ratio, ..
        } = layout
        else {
            panic!("not a split")
        };
        assert_eq!(*direction, Direction::Horizontal);
        assert_eq!(*ratio, 0.5);
        assert_eq!(layer.blocks[0].owner.as_deref(), Some("client:c"));
        assert!(layer.blocks[1].is_terminal());
        assert_eq!(view.block("block:2").unwrap().0.window_id, "window:w");
    }

    #[test]
    fn unknown_values_take_the_documented_defaults() {
        let mut value = documented_example();
        value["future_field"] = json!(1);
        let layer = &mut value["windows"][0]["layers"][0];
        layer["kind"] = json!("sidecar");
        layer["state"] = json!("minimized");
        layer["layout"]["split"]["direction"] = json!("diagonal");
        value["windows"][0]["layers"]
            .as_array_mut()
            .unwrap()
            .push(json!({"layer_id": "layer:f", "kind": "floating", "bounds": [0.1, 0.1, 0.5, 0.5], "state": "shimmering", "layout": null, "blocks": null}));
        let view = SessionView::decode(value).unwrap();
        let layers = &view.windows[0].layers;
        assert_eq!(layers[0].kind, LayerKind::Floating);
        assert!(layers[0].minimized);
        let LayoutNode::Split { direction, .. } = layers[0].layout.as_ref().unwrap() else {
            panic!("not a split")
        };
        assert_eq!(*direction, Direction::Horizontal);
        assert!(!layers[1].minimized);
        assert!(layers[1].layout.is_none());
        assert!(layers[1].blocks.is_empty());
    }

    #[test]
    fn null_ids_are_dropped_and_null_arrays_are_empty() {
        let value = json!({
          "revision": 1, "session_id": "session:s",
          "windows": [
            {"window_id": null, "layers": []},
            {"window_id": "window:x", "layers": null}
          ]
        });
        let view = SessionView::decode(value).unwrap();
        assert_eq!(view.windows.len(), 1);
        assert!(view.windows[0].layers.is_empty());
        let empty = SessionView::decode(json!({"revision": 0, "session_id": "s", "windows": null}))
            .unwrap();
        assert!(empty.windows.is_empty());
    }

    #[test]
    fn a_node_without_block_or_split_fails() {
        let mut value = documented_example();
        value["windows"][0]["layers"][0]["layout"] = json!({"rect": [0, 0, 1, 1]});
        assert!(SessionView::decode(value).is_err());
    }

    #[test]
    fn revision_comparison() {
        let view = SessionView::decode(documented_example()).unwrap();
        assert!(view.is_older_than(8));
        assert!(!view.is_older_than(7));
        assert!(!view.is_older_than(3));
    }
}
