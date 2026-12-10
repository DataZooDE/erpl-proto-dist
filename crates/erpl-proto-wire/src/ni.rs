//! NI framing — the outermost layer of an RFC connection.
//!
//! See `docs/spec/01-ni-framing.md`. Sans-IO: the decoder is fed bytes from
//! wherever the caller got them and yields whole frames; it never reads a
//! socket. That is what lets the entire protocol be tested against recorded
//! captures with no network, and lets one implementation serve the blocking
//! client, the async client, and the tracing proxy alike.

use core::fmt;

/// A frame's 4-byte big-endian length prefix.
pub const LENGTH_PREFIX_LEN: usize = 4;

/// Default ceiling on a single frame's payload, refusing absurd allocations
/// driven by a malformed or hostile length prefix.
pub const DEFAULT_MAX_PAYLOAD_LEN: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NiError {
    /// The peer declared a payload larger than the configured ceiling.
    PayloadTooLarge { declared: usize, limit: usize },
}

impl fmt::Display for NiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NiError::PayloadTooLarge { declared, limit } => write!(
                f,
                "NI payload of {declared} bytes exceeds the configured limit of {limit}"
            ),
        }
    }
}

impl core::error::Error for NiError {}

/// Encodes `payload` as an NI frame, appending to `out`.
pub fn encode_frame(payload: &[u8], out: &mut Vec<u8>) {
    out.reserve(LENGTH_PREFIX_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
}

/// Incremental NI frame decoder.
///
/// Bytes arrive in whatever chunks the transport produced — spec rule NI-2
/// records that a frame is not guaranteed to arrive in one read — so the
/// decoder buffers across calls and yields frames only once complete.
#[derive(Debug)]
pub struct NiDecoder {
    buf: Vec<u8>,
    /// Bytes at the front of `buf` already handed out, reclaimed on compaction
    /// rather than by shifting on every frame.
    consumed: usize,
    max_payload_len: usize,
}

impl Default for NiDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl NiDecoder {
    pub fn new() -> Self {
        Self::with_max_payload_len(DEFAULT_MAX_PAYLOAD_LEN)
    }

    pub fn with_max_payload_len(max_payload_len: usize) -> Self {
        Self {
            buf: Vec::new(),
            consumed: 0,
            max_payload_len,
        }
    }

    /// Adds received bytes to the decoder's buffer.
    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Number of buffered bytes not yet formed into a frame.
/// The decoder's current buffer capacity, for tests asserting it is returned
    /// to the allocator after a large frame.
    pub fn buffer_capacity(&self) -> usize {
        self.buf.capacity()
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len() - self.consumed
    }

    /// Returns the next complete frame's payload, or `None` if more bytes are
    /// needed.
    pub fn next_frame(&mut self) -> Result<Option<&[u8]>, NiError> {
        // Compaction happens here, before the returned borrow exists. Doing it
        // after computing the frame slice would invalidate that slice.
        self.compact_if_wasteful();

        let available = &self.buf[self.consumed..];
        if available.len() < LENGTH_PREFIX_LEN {
            return Ok(None);
        }

        let declared = u32::from_be_bytes([
            available[0],
            available[1],
            available[2],
            available[3],
        ]) as usize;

        if declared > self.max_payload_len {
            return Err(NiError::PayloadTooLarge {
                declared,
                limit: self.max_payload_len,
            });
        }

        // Checked: `declared` is peer-controlled and `max_payload_len` is
        // caller-configurable, so the sum must not be assumed to fit.
        let Some(needed) = LENGTH_PREFIX_LEN.checked_add(declared) else {
            return Err(NiError::PayloadTooLarge {
                declared,
                limit: self.max_payload_len,
            });
        };
        if available.len() < needed {
            return Ok(None);
        }

        let begin = self.consumed + LENGTH_PREFIX_LEN;
        let end = begin + declared;
        self.consumed = end;
        Ok(Some(&self.buf[begin..end]))
    }

    /// Drops fully-consumed prefix bytes once they dominate the buffer, so a
    /// long-lived connection does not grow without bound. Amortised: the copy
    /// happens at most once per doubling of live data, so a stream of N bytes
    /// costs O(N) copying overall rather than O(N) per frame.
    fn compact_if_wasteful(&mut self) {
        if self.consumed > 0 && self.consumed.saturating_mul(2) >= self.buf.len() {
            self.buf.drain(..self.consumed);
            self.consumed = 0;
        }
        // Scalability: draining keeps the allocation, so a connection that once
        // received a 100 MB frame would pin 100 MB for the rest of its life on
        // a buffer that is now nearly empty. Return capacity to the allocator
        // once the live set is small again but the reservation is large.
        const KEEP_CAPACITY: usize = 64 * 1024;
        let live = self.buf.len() - self.consumed;
        if self.buf.capacity() > KEEP_CAPACITY && live.saturating_mul(4) < self.buf.capacity() {
            self.buf.shrink_to(live.max(KEEP_CAPACITY));
        }
    }
}
