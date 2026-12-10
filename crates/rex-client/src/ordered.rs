//! Keeping terminal writes to one block in order.
//!
//! The server runs block methods such as `com.superlogical.terminal.write`
//! alongside each other, so two writes in flight can land out of order. An
//! [`OrderedWriter`] sends one write at a time per block and joins writes
//! that queued up meanwhile. A failed write is reported and dropped: after a
//! reconnect the server may already have applied it, so it is never resent.

use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::control::ControlConnection;
use crate::error::RexError;

/// Joined writes stay well below the 64 KiB minimum message limit.
const MAX_BATCH_BYTES: usize = 32 * 1024;

/// Queues text for one terminal block.
#[derive(Clone, Debug)]
pub struct OrderedWriter {
    queue: mpsc::UnboundedSender<String>,
}

impl OrderedWriter {
    /// Starts the writer task. `on_error` receives each failed write.
    pub fn spawn(
        control: Arc<ControlConnection>,
        session_id: String,
        block_id: String,
        on_error: impl Fn(RexError) + Send + 'static,
    ) -> (Self, JoinHandle<()>) {
        let (queue, mut rx) = mpsc::unbounded_channel::<String>();
        let task = tokio::spawn(async move {
            let mut carry: Option<String> = None;
            loop {
                let first = match carry.take() {
                    Some(text) => text,
                    None => match rx.recv().await {
                        Some(text) => text,
                        None => return,
                    },
                };
                let mut batch = first;
                while batch.len() < MAX_BATCH_BYTES {
                    match rx.try_recv() {
                        Ok(more) if batch.len() + more.len() <= MAX_BATCH_BYTES => {
                            batch.push_str(&more)
                        }
                        Ok(more) => {
                            carry = Some(more);
                            break;
                        }
                        Err(_) => break,
                    }
                }
                for part in split_utf8(&batch, MAX_BATCH_BYTES) {
                    if let Err(error) = control.terminal_write(&session_id, &block_id, part).await {
                        on_error(error);
                        break;
                    }
                }
            }
        });
        (Self { queue }, task)
    }

    /// Queues text. Fails only after the writer task has stopped.
    pub fn write(&self, text: impl Into<String>) -> Result<(), RexError> {
        let text = text.into();
        if text.is_empty() {
            return Ok(());
        }
        self.queue.send(text).map_err(|_| RexError::Closed {
            code: 1000,
            reason: "terminal writer stopped".into(),
        })
    }
}

/// Splits text into parts of at most `limit` bytes on character boundaries.
fn split_utf8(text: &str, limit: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut rest = text;
    while rest.len() > limit {
        let mut cut = limit;
        while !rest.is_char_boundary(cut) {
            cut -= 1;
        }
        parts.push(&rest[..cut]);
        rest = &rest[cut..];
    }
    if !rest.is_empty() {
        parts.push(rest);
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::split_utf8;

    #[test]
    fn splits_on_character_boundaries() {
        let text = "aé".repeat(10);
        let parts = split_utf8(&text, 4);
        assert!(parts.iter().all(|part| part.len() <= 4));
        assert_eq!(parts.concat(), text);
    }
}
