//! Stepping over the Ghostty snapshot at the head of a terminal stream.
//!
//! The layout is an eight-byte `GHOSTSNP` magic and a u16 version, then
//! records of tag u16, length u32, and CRC-32C u32 (little-endian), where the
//! checksum covers the tag, the length, and the payload. The record with tag
//! [`TAG_FINISH`] ends the snapshot. The approach follows FloSch62/muxus
//! (MIT): renderers that cannot import Ghostty snapshots check and drop it,
//! and draw the screen from `com.superlogical.terminal.format` instead.

use crate::error::RexError;

const MAGIC: &[u8; 8] = b"GHOSTSNP";
const ENVELOPE_LEN: usize = 10;
const HEADER_LEN: usize = 10;
/// The only snapshot version this client reads.
pub const SNAPSHOT_VERSION: u16 = 1;
/// The record tag that ends a snapshot.
pub const TAG_FINISH: u16 = 6;
/// No real record comes near this; a larger length means a misread stream.
const MAX_RECORD_LEN: u32 = 256 * 1024 * 1024;

const fn crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                (value >> 1) ^ 0x82f6_3b78
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

static CRC32C: [u32; 256] = crc32c_table();

/// CRC-32C (Castagnoli) of `data`, continuing from `seed`.
pub fn crc32c(data: &[u8], seed: u32) -> u32 {
    let mut crc = !seed;
    for &byte in data {
        crc = CRC32C[((crc ^ u32::from(byte)) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Envelope,
    Header,
    Payload,
    Done,
}

/// Checks and drops a snapshot however the stream is split into messages.
#[derive(Debug)]
pub struct SnapshotSkipper {
    phase: Phase,
    held: [u8; HEADER_LEN],
    held_len: usize,
    tag: u16,
    remaining: u32,
    expected_crc: u32,
    crc: u32,
    skipped: u64,
}

impl Default for SnapshotSkipper {
    fn default() -> Self {
        Self::new()
    }
}

impl SnapshotSkipper {
    pub fn new() -> Self {
        Self {
            phase: Phase::Envelope,
            held: [0; HEADER_LEN],
            held_len: 0,
            tag: 0,
            remaining: 0,
            expected_crc: 0,
            crc: 0,
            skipped: 0,
        }
    }

    /// Whether the whole snapshot has passed.
    pub fn done(&self) -> bool {
        self.phase == Phase::Done
    }

    /// Bytes of snapshot consumed so far, envelope included.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// Takes the next bytes. Returns the offset in `chunk` where output after
    /// the snapshot begins, once the snapshot ends in this chunk.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Option<usize>, RexError> {
        let mut offset = 0;
        while self.phase != Phase::Done && offset < chunk.len() {
            if self.phase == Phase::Payload {
                let take = (self.remaining as usize).min(chunk.len() - offset);
                self.crc = crc32c(&chunk[offset..offset + take], self.crc);
                offset += take;
                self.remaining -= take as u32;
                if self.remaining == 0 {
                    self.end_record()?;
                }
                continue;
            }
            let wanted = if self.phase == Phase::Envelope {
                ENVELOPE_LEN
            } else {
                HEADER_LEN
            };
            let take = (wanted - self.held_len).min(chunk.len() - offset);
            self.held[self.held_len..self.held_len + take]
                .copy_from_slice(&chunk[offset..offset + take]);
            self.held_len += take;
            offset += take;
            if self.held_len < wanted {
                break;
            }
            self.held_len = 0;
            if self.phase == Phase::Envelope {
                self.read_envelope()?;
            } else {
                self.read_header()?;
            }
        }
        self.skipped += offset as u64;
        Ok((self.phase == Phase::Done).then_some(offset))
    }

    fn read_envelope(&mut self) -> Result<(), RexError> {
        if &self.held[..8] != MAGIC {
            return Err(RexError::Snapshot(
                "stream does not start with GHOSTSNP".into(),
            ));
        }
        let version = u16::from_le_bytes([self.held[8], self.held[9]]);
        if version != SNAPSHOT_VERSION {
            return Err(RexError::Snapshot(format!(
                "snapshot version {version} is newer than this client reads"
            )));
        }
        self.phase = Phase::Header;
        Ok(())
    }

    fn read_header(&mut self) -> Result<(), RexError> {
        self.tag = u16::from_le_bytes([self.held[0], self.held[1]]);
        self.remaining = u32::from_le_bytes(self.held[2..6].try_into().expect("4 bytes"));
        self.expected_crc = u32::from_le_bytes(self.held[6..10].try_into().expect("4 bytes"));
        if self.remaining > MAX_RECORD_LEN {
            return Err(RexError::Snapshot(
                "snapshot record is implausibly long".into(),
            ));
        }
        self.crc = crc32c(&self.held[..6], 0);
        self.phase = Phase::Payload;
        if self.remaining == 0 {
            self.end_record()?;
        }
        Ok(())
    }

    fn end_record(&mut self) -> Result<(), RexError> {
        if self.crc != self.expected_crc {
            return Err(RexError::Snapshot(
                "snapshot record checksum mismatch".into(),
            ));
        }
        // Record kinds added later are stepped over like the rest.
        self.phase = if self.tag == TAG_FINISH {
            Phase::Done
        } else {
            Phase::Header
        };
        Ok(())
    }
}

/// Builds a snapshot from `(tag, payload)` records; for tests and the test
/// kit. The caller adds the [`TAG_FINISH`] record.
pub fn encode_snapshot(records: &[(u16, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    for (tag, payload) in records {
        let mut header = Vec::with_capacity(6);
        header.extend_from_slice(&tag.to_le_bytes());
        header.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        let crc = crc32c(payload, crc32c(&header, 0));
        out.extend_from_slice(&header);
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(payload);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<u8> {
        encode_snapshot(&[
            (1, b"grid"),
            (2, b""),
            (99, b"future record"),
            (TAG_FINISH, b""),
        ])
    }

    #[test]
    fn crc32c_matches_the_standard_check_value() {
        assert_eq!(crc32c(b"123456789", 0), 0xe306_9283);
    }

    #[test]
    fn whole_snapshot_then_output() {
        let mut stream = sample();
        stream.extend_from_slice(b"hello");
        let mut skipper = SnapshotSkipper::new();
        let end = skipper.push(&stream).unwrap().unwrap();
        assert_eq!(&stream[end..], b"hello");
        assert_eq!(skipper.skipped(), (stream.len() - 5) as u64);
    }

    #[test]
    fn every_split_point_gives_the_same_output() {
        let mut stream = sample();
        stream.extend_from_slice(b"after");
        for split in 0..=stream.len() {
            let mut skipper = SnapshotSkipper::new();
            let mut output = Vec::new();
            for part in [&stream[..split], &stream[split..]] {
                if skipper.done() {
                    output.extend_from_slice(part);
                } else if let Some(end) = skipper.push(part).unwrap() {
                    output.extend_from_slice(&part[end..]);
                }
            }
            assert_eq!(output, b"after", "split at {split}");
        }
    }

    #[test]
    fn byte_by_byte_works() {
        let stream = sample();
        let mut skipper = SnapshotSkipper::new();
        for (index, byte) in stream.iter().enumerate() {
            let result = skipper.push(std::slice::from_ref(byte)).unwrap();
            assert_eq!(result.is_some(), index == stream.len() - 1);
        }
    }

    #[test]
    fn corrupt_payload_fails() {
        let mut stream = sample();
        let payload = stream
            .windows(6)
            .position(|window| window == b"future")
            .unwrap();
        stream[payload] ^= 0xff;
        assert!(SnapshotSkipper::new().push(&stream).is_err());
    }

    #[test]
    fn wrong_magic_or_version_fails() {
        assert!(SnapshotSkipper::new().push(b"NOTSNAPS\x01\x00").is_err());
        assert!(SnapshotSkipper::new().push(b"GHOSTSNP\x02\x00").is_err());
    }
}
