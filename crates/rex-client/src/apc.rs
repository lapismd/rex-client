//! In-band Rex messages in a terminal stream.
//!
//! Rex places its own messages in the output as `ESC _ rex1;<nonce>;<json>
//! ESC \`, where `<nonce>` is the WELCOME's channel nonce in decimal. A
//! sequence with another nonce was printed by a program and passes through
//! untouched. The parser keeps state across messages, so where the stream is
//! split never changes the result.

use serde::Deserialize;
use serde_json::Value;

const ESC: u8 = 0x1b;
/// Our messages are small; a longer one is treated as program output.
const MAX_MESSAGE_LEN: usize = 1024 * 1024;

/// One of Rex's in-band messages.
#[derive(Clone, Debug, PartialEq)]
pub enum RexMessage {
    /// The terminal's size, and the owner when the size was set.
    Resize {
        cols: u16,
        rows: u16,
        cell_width_px: u32,
        cell_height_px: u32,
        owner: Option<String>,
    },
    /// The terminal's default colors. Each replaces the one before.
    Theme(Theme),
    /// The program exited; the stream stays open.
    ChildExited { exit_code: i32 },
    /// A type this client doesn't know, with its JSON.
    Unknown(Value),
}

/// Default colors from a `theme` message.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Theme {
    #[serde(default)]
    pub foreground: Option<String>,
    #[serde(default)]
    pub background: Option<String>,
    #[serde(default)]
    pub cursor: Option<String>,
    /// `index=RRGGBB` entries.
    #[serde(default)]
    pub palette: Vec<String>,
    #[serde(default)]
    pub scheme: Option<String>,
}

impl RexMessage {
    fn decode(json: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(json).ok()?;
        let number = |name: &str| value.get(name).and_then(Value::as_u64);
        Some(match value.get("type")?.as_str()? {
            "resize" => Self::Resize {
                cols: u16::try_from(number("cols")?).ok()?,
                rows: u16::try_from(number("rows")?).ok()?,
                cell_width_px: number("cell_width_px").unwrap_or(0) as u32,
                cell_height_px: number("cell_height_px").unwrap_or(0) as u32,
                owner: value
                    .get("owner")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
            },
            "theme" => Self::Theme(serde_json::from_value(value).ok()?),
            "child_exited" => Self::ChildExited {
                exit_code: value
                    .get("exit_code")
                    .and_then(Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok())
                    .unwrap_or(-1),
            },
            _ => Self::Unknown(value),
        })
    }
}

/// Output bytes and messages, in stream order.
#[derive(Clone, Debug, PartialEq)]
pub enum ApcItem {
    Output(Vec<u8>),
    Message(RexMessage),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ground,
    /// Saw ESC in ground.
    Escape,
    /// Inside `ESC _`, matching our prefix; `held` has what was matched.
    Prefix,
    /// Inside a foreign APC: pass bytes through until `ESC \`.
    Foreign {
        escape: bool,
    },
    /// Inside one of our messages: collect JSON until `ESC \`.
    Ours {
        escape: bool,
    },
}

/// Removes Rex's messages from terminal output.
#[derive(Debug)]
pub struct ApcFilter {
    prefix: Vec<u8>,
    state: State,
    held: Vec<u8>,
    json: Vec<u8>,
}

impl ApcFilter {
    pub fn new(nonce: u64) -> Self {
        Self {
            prefix: format!("\x1b_rex1;{nonce};").into_bytes(),
            state: State::Ground,
            held: Vec::new(),
            json: Vec::new(),
        }
    }

    /// Feeds the next bytes. Held bytes of an incomplete sequence come out
    /// on a later call.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<ApcItem> {
        let mut items = Vec::new();
        let mut output = Vec::with_capacity(chunk.len());
        for &byte in chunk {
            self.step(byte, &mut output, &mut items);
        }
        if !output.is_empty() {
            items.push(ApcItem::Output(output));
        }
        items
    }

    fn step(&mut self, byte: u8, output: &mut Vec<u8>, items: &mut Vec<ApcItem>) {
        match self.state {
            State::Ground => {
                if byte == ESC {
                    self.state = State::Escape;
                } else {
                    output.push(byte);
                }
            }
            State::Escape => {
                if byte == b'_' {
                    self.held.clear();
                    self.held.extend_from_slice(b"\x1b_");
                    self.state = State::Prefix;
                } else if byte == ESC {
                    output.push(ESC);
                } else {
                    output.push(ESC);
                    output.push(byte);
                    self.state = State::Ground;
                }
            }
            State::Prefix => {
                let index = self.held.len();
                if self.prefix[index] == byte {
                    self.held.push(byte);
                    if self.held.len() == self.prefix.len() {
                        self.held.clear();
                        self.json.clear();
                        self.state = State::Ours { escape: false };
                    }
                } else {
                    // Not ours: release what was held, then treat this byte
                    // as part of the foreign sequence.
                    output.append(&mut self.held);
                    self.state = State::Foreign { escape: false };
                    self.step(byte, output, items);
                }
            }
            State::Foreign { escape } => {
                output.push(byte);
                self.state = if escape && byte == b'\\' {
                    State::Ground
                } else {
                    State::Foreign {
                        escape: byte == ESC,
                    }
                };
            }
            State::Ours { escape } => {
                if escape && byte == b'\\' {
                    if !output.is_empty() {
                        items.push(ApcItem::Output(std::mem::take(output)));
                    }
                    if let Some(message) = RexMessage::decode(&self.json) {
                        items.push(ApcItem::Message(message));
                    }
                    self.json.clear();
                    self.state = State::Ground;
                    return;
                }
                if escape {
                    self.json.push(ESC);
                }
                if byte == ESC {
                    self.state = State::Ours { escape: true };
                    return;
                }
                self.json.push(byte);
                self.state = State::Ours { escape: false };
                if self.json.len() > MAX_MESSAGE_LEN {
                    // Too long to be ours: give it back as output.
                    output.extend_from_slice(&self.prefix);
                    output.append(&mut self.json);
                    self.state = State::Foreign { escape: false };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: u64 = 12345;

    fn run(chunks: &[&[u8]]) -> (Vec<u8>, Vec<RexMessage>) {
        let mut filter = ApcFilter::new(NONCE);
        let mut output = Vec::new();
        let mut messages = Vec::new();
        for chunk in chunks {
            for item in filter.push(chunk) {
                match item {
                    ApcItem::Output(bytes) => output.extend(bytes),
                    ApcItem::Message(message) => messages.push(message),
                }
            }
        }
        (output, messages)
    }

    fn stream() -> Vec<u8> {
        let mut bytes = b"ls\r\n\x1b[1mbold\x1b[0m".to_vec();
        bytes.extend_from_slice(
            b"\x1b_rex1;12345;{\"type\":\"resize\",\"cols\":80,\"rows\":24,\"cell_width_px\":8,\"cell_height_px\":16,\"owner\":\"client:a\"}\x1b\\",
        );
        bytes.extend_from_slice(b"\x1b_rex1;999;{\"type\":\"resize\",\"cols\":1,\"rows\":1}\x1b\\");
        bytes.extend_from_slice(b"\x1b_Gimage\x1b\\");
        bytes.extend_from_slice(b"mid\x1b\x1b[A");
        bytes.extend_from_slice(b"\x1b_rex1;12345;{\"type\":\"theme\",\"background\":\"#000000\",\"palette\":[\"1=ff0000\"]}\x1b\\");
        bytes.extend_from_slice(b"\x1b_rex1;12345;{\"type\":\"novel\",\"x\":1}\x1b\\");
        bytes.extend_from_slice(
            b"\x1b_rex1;12345;{\"type\":\"child_exited\",\"exit_code\":3}\x1b\\end",
        );
        bytes
    }

    fn expected_output() -> Vec<u8> {
        let mut bytes = b"ls\r\n\x1b[1mbold\x1b[0m".to_vec();
        bytes.extend_from_slice(b"\x1b_rex1;999;{\"type\":\"resize\",\"cols\":1,\"rows\":1}\x1b\\");
        bytes.extend_from_slice(b"\x1b_Gimage\x1b\\");
        bytes.extend_from_slice(b"mid\x1b\x1b[Aend");
        bytes
    }

    #[test]
    fn strips_our_messages_and_keeps_everything_else() {
        let (output, messages) = run(&[&stream()]);
        assert_eq!(output, expected_output());
        assert_eq!(messages.len(), 4);
        assert_eq!(
            messages[0],
            RexMessage::Resize {
                cols: 80,
                rows: 24,
                cell_width_px: 8,
                cell_height_px: 16,
                owner: Some("client:a".into())
            }
        );
        let RexMessage::Theme(theme) = &messages[1] else {
            panic!("not a theme")
        };
        assert_eq!(theme.background.as_deref(), Some("#000000"));
        assert_eq!(theme.palette, vec!["1=ff0000".to_owned()]);
        assert!(matches!(messages[2], RexMessage::Unknown(_)));
        assert_eq!(messages[3], RexMessage::ChildExited { exit_code: 3 });
    }

    #[test]
    fn every_two_way_split_gives_the_same_result() {
        let bytes = stream();
        let (whole_output, whole_messages) = run(&[&bytes]);
        for split in 0..=bytes.len() {
            let (output, messages) = run(&[&bytes[..split], &bytes[split..]]);
            assert_eq!(output, whole_output, "split at {split}");
            assert_eq!(messages, whole_messages, "split at {split}");
        }
    }

    #[test]
    fn byte_by_byte_gives_the_same_result() {
        let bytes = stream();
        let chunks: Vec<&[u8]> = bytes.chunks(1).collect();
        assert_eq!(run(&chunks), run(&[&bytes]));
    }

    #[test]
    fn messages_stay_in_order_with_output() {
        let mut filter = ApcFilter::new(NONCE);
        let items =
            filter.push(b"a\x1b_rex1;12345;{\"type\":\"child_exited\",\"exit_code\":0}\x1b\\b");
        assert_eq!(
            items,
            vec![
                ApcItem::Output(b"a".to_vec()),
                ApcItem::Message(RexMessage::ChildExited { exit_code: 0 }),
                ApcItem::Output(b"b".to_vec()),
            ]
        );
    }
}
