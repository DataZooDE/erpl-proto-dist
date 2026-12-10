//! SAP LZH decompression.
//!
//! See `docs/spec/08-compression.md`.
//!
//! SAP's "LZH" is **DEFLATE** (RFC 1951) with one deviation: the bitstream
//! opens with a two-bit value selecting a further 0-3 bits to discard, before
//! the first block header. Everything after that — fixed and dynamic Huffman
//! blocks, the length and distance code tables, LSB-first bit packing — is
//! ordinary deflate. That single prefix is why an off-the-shelf inflate fails
//! on the very first symbol.
//!
//! Stored blocks (type 0) are not produced by SAP's compressor and are
//! rejected rather than guessed at.
//!
//! The decoder consumes untrusted network data, so it is written to return
//! errors rather than panic, and it never allocates more than the declared
//! output size.
//!
//! # Performance, and what has been tried
//!
//! Measured at ~830 MB/s on `tests/fixtures/lzc_compressed_64.bin`. zlib
//! reaches 1-1.5 GB/s, and the difference is mostly unavailable here because
//! this crate is `#![forbid(unsafe_code)]`: zlib-class inflaters write into
//! uninitialised output with `set_len` plus raw pointer copies, and check no
//! bounds in the inner loops.
//!
//! Four changes were implemented and benchmarked, and **all four regressed**:
//!
//! | Change | Result |
//! |---|---|
//! | `extend_from_within` for back-references | 826 -> 730-774 MB/s |
//! | the same, with a short-match threshold | 722 MB/s |
//! | 64-bit bit buffer refilled 8 bytes at a time | 736 MB/s |
//! | eager refill to 24 bits | 706 MB/s |
//! | caching the fixed Huffman tables in a `OnceLock` | 531 MB/s |
//!
//! The last is the most instructive: caching saves an allocation per fixed
//! block, but forces the decode loop to reach the tables through a reference,
//! and the indirection costs far more than the allocation. Lazy refill beats
//! eager refill because the refill loop is rarely entered at all, so topping up
//! is work done for nothing. And the safe bulk copy's bounds checking exceeds
//! what a plain push loop costs, because the loop's checks are already
//! hoisted.
//!
//! Further gains realistically need `unsafe`, which would mean giving up
//! `forbid(unsafe_code)` on a decoder that parses hostile network input. At
//! 830 MB/s against an end-to-end rate of 27 MB/s, that is not a trade worth
//! making today.

use core::fmt;

/// Bytes of SAP compression header preceding the deflate stream.
pub const SAP_HEADER_LEN: usize = 8;

/// `CS_ALGORITHM_LZH`: the low nibble of the version/algorithm byte.
pub const ALGORITHM_LZH: u8 = 2;
/// `CS_ALGORITHM_LZC`.
pub const ALGORITHM_LZC: u8 = 1;

/// Copy lengths for length codes 257..287.
const LENGTH_BASE: [u16; 31] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258, 0, 0,
];
/// Extra bits for those codes; 99 marks the two invalid codes.
const LENGTH_EXTRA: [u8; 31] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0, 99, 99,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Order in which code-length code lengths are stored.
const CODE_LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompressError {
    /// Fewer bytes than the compression header needs.
    TooShort { len: usize },
    /// The algorithm byte names something we do not implement.
    UnsupportedAlgorithm { algorithm: u8 },
    /// The bitstream ended before the data did.
    UnexpectedEnd,
    /// A Huffman code that no symbol maps to.
    InvalidCode,
    /// A block type SAP's compressor does not emit.
    UnsupportedBlockType { block_type: u8 },
    /// A code-length sequence that describes more codes than exist.
    BadCodeLengths,
    /// A back-reference pointing before the start of the output.
    DistanceTooFar { distance: usize, produced: usize },
    /// More output than the header declared.
    OutputOverflow { declared: usize },
}

impl fmt::Display for CompressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompressError::TooShort { len } => {
                write!(f, "compressed stream of {len} bytes is shorter than its header")
            }
            CompressError::UnsupportedAlgorithm { algorithm } => write!(
                f,
                "compression algorithm {algorithm} is not implemented (LZH is 2)"
            ),
            CompressError::UnexpectedEnd => write!(f, "compressed stream ended mid-symbol"),
            CompressError::InvalidCode => write!(f, "invalid Huffman code"),
            CompressError::UnsupportedBlockType { block_type } => {
                write!(f, "deflate block type {block_type} is not supported")
            }
            CompressError::BadCodeLengths => write!(f, "malformed code-length sequence"),
            CompressError::DistanceTooFar { distance, produced } => write!(
                f,
                "back-reference of {distance} bytes with only {produced} produced"
            ),
            CompressError::OutputOverflow { declared } => {
                write!(f, "stream produced more than the declared {declared} bytes")
            }
        }
    }
}

impl core::error::Error for CompressError {}

/// The SAP compression header that precedes the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub uncompressed_len: usize,
    /// Low nibble of the version/algorithm byte.
    pub algorithm: u8,
    /// High nibble: the format version.
    pub version: u8,
}

/// Parses the 8-byte SAP compression header.
pub fn parse_header(data: &[u8]) -> Result<Header, CompressError> {
    if data.len() < SAP_HEADER_LEN {
        return Err(CompressError::TooShort { len: data.len() });
    }
    let veralg = data[4];
    Ok(Header {
        uncompressed_len: u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize,
        // CS_ALGORITHM_LZH is 2 and CS_LZH_VERSION is 1, packed as 0x12.
        algorithm: veralg & 0x0f,
        version: veralg >> 4,
    })
}

/// Decompresses a SAP-compressed buffer: header followed by payload.
pub fn decompress(data: &[u8]) -> Result<Vec<u8>, CompressError> {
    decompress_into(data, Vec::with_capacity)
}

/// [`decompress`] into a sink the caller makes (see [`inflate_into`]).
pub fn decompress_into<S: InflateSink>(
    data: &[u8],
    make: impl FnOnce(usize) -> S,
) -> Result<S, CompressError> {
    let header = parse_header(data)?;
    if header.algorithm != ALGORITHM_LZH {
        return Err(CompressError::UnsupportedAlgorithm {
            algorithm: header.algorithm,
        });
    }
    inflate_into(&data[SAP_HEADER_LEN..], header.uncompressed_len, make)
}

/// LSB-first bit reader over the compressed payload.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bits: u32,
    count: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bits: 0,
            count: 0,
        }
    }

    /// Returns the next `n` bits without consuming them, or `None` when the
    /// buffer cannot supply that many.
    #[inline]
    fn peek(&mut self, n: u32) -> Option<u32> {
        while self.count < n {
            if self.pos >= self.data.len() {
                return None;
            }
            self.bits |= (self.data[self.pos] as u32) << self.count;
            self.pos += 1;
            self.count += 8;
        }
        Some(self.bits & ((1u32 << n) - 1))
    }

    /// Drops `n` bits already accounted for by `peek`.
    #[inline]
    fn discard(&mut self, n: u32) {
        self.bits >>= n;
        self.count -= n;
    }

    /// Discards any partial byte and returns the offset in `data` of the next
    /// unread whole byte, giving back bytes the bit buffer had already pulled.
    ///
    /// Stored (type 0) blocks are byte-aligned raw data, so the reader must be
    /// able to leave bit mode without losing buffered bytes.
    fn align_to_byte(&mut self) -> usize {
        self.discard(self.count % 8);
        let buffered = (self.count / 8) as usize;
        self.bits = 0;
        self.count = 0;
        self.pos -= buffered;
        self.pos
    }

    /// Reads `n` bits, LSB first.
    ///
    /// Reading past the end is an error rather than an implicit zero fill: a
    /// truncated stream should be reported, not silently decoded into
    /// plausible output.
    fn take(&mut self, n: u32) -> Result<u32, CompressError> {
        while self.count < n {
            if self.pos >= self.data.len() {
                return Err(CompressError::UnexpectedEnd);
            }
            self.bits |= (self.data[self.pos] as u32) << self.count;
            self.pos += 1;
            self.count += 8;
        }
        let value = self.bits & ((1u32 << n) - 1);
        self.bits >>= n;
        self.count -= n;
        Ok(value)
    }
}

/// Bits resolved by one primary table lookup.
///
/// Nine bits covers every literal code in a typical dynamic block and both
/// fixed tables, so the common path is a single indexed read. Codes longer
/// than this fall back to a bit-at-a-time walk, which is rare enough not to
/// matter.
const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;

/// A canonical Huffman decoder.
///
/// Holds both a direct-indexed table for short codes and the counts/symbols
/// form for the tail. The table is what makes decoding cheap: without it every
/// symbol costs one bit-read and one comparison per bit of its code, which
/// measured ~38% more CPU than the reference implementation on a 20 MB read.
struct Huffman {
    /// Number of codes of each length, 1..=15.
    counts: [u16; 16],
    /// Symbols ordered by code length then value.
    symbols: Vec<u16>,
    /// Indexed by the next `FAST_BITS` bits, LSB first. Packs the symbol in
    /// the low 16 bits and its code length in the high bits; length 0 means
    /// "too long, take the slow path".
    fast: Vec<u32>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self, CompressError> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l as usize > 15 {
                return Err(CompressError::BadCodeLengths);
            }
            counts[l as usize] += 1;
        }
        // A single unused code is legal (an absent distance tree), but an
        // over-subscribed set is not.
        counts[0] = 0;
        let mut left = 1i32;
        for len in 1..16 {
            left <<= 1;
            left -= counts[len] as i32;
            if left < 0 {
                return Err(CompressError::BadCodeLengths);
            }
        }

        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (symbol, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = symbol as u16;
                offsets[l as usize] += 1;
            }
        }

        // Build the direct-indexed table by walking canonical codes in the
        // same order the slow path would.
        let mut fast = vec![0u32; FAST_SIZE];
        let mut code: u32 = 0;
        let mut index = 0usize;
        for len in 1..16u32 {
            for _ in 0..counts[len as usize] {
                if len <= FAST_BITS {
                    // The code occupies the low `len` bits, reversed, and every
                    // index sharing that prefix decodes to this symbol.
                    let reversed = reverse_bits(code, len);
                    let symbol = symbols[index] as u32;
                    let entry = (len << 16) | symbol;
                    let step = 1usize << len;
                    let mut slot = reversed as usize;
                    while slot < FAST_SIZE {
                        fast[slot] = entry;
                        slot += step;
                    }
                }
                index += 1;
                code += 1;
            }
            code <<= 1;
        }

        Ok(Self {
            counts,
            symbols,
            fast,
        })
    }

    /// Decodes one symbol.
    ///
    /// Tries the direct-indexed table first and falls back to the
    /// length-by-length walk for codes longer than `FAST_BITS`.
    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CompressError> {
        if let Some(peek) = reader.peek(FAST_BITS) {
            let entry = self.fast[peek as usize];
            let len = entry >> 16;
            if len != 0 {
                reader.discard(len);
                return Ok(entry as u16);
            }
        }
        self.decode_slow(reader)
    }

    /// The bit-at-a-time path, for long codes and the end of the buffer.
    fn decode_slow(&self, reader: &mut BitReader<'_>) -> Result<u16, CompressError> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for len in 1..16 {
            code |= reader.take(1)? as i32;
            let count = self.counts[len] as i32;
            if code - count < first {
                let at = (index + (code - first)) as usize;
                return self
                    .symbols
                    .get(at)
                    .copied()
                    .ok_or(CompressError::InvalidCode);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(CompressError::InvalidCode)
    }
}

/// Reverses the low `len` bits of `code`, since canonical codes are written
/// MSB-first but read LSB-first.
fn reverse_bits(code: u32, len: u32) -> u32 {
    let mut out = 0;
    for i in 0..len {
        out |= ((code >> i) & 1) << (len - 1 - i);
    }
    out
}

/// Fixed Huffman code lengths (RFC 1951 §3.2.6).
fn fixed_tables() -> (Huffman, Huffman) {
    let mut literal = [0u8; 288];
    literal[..144].fill(8);
    literal[144..256].fill(9);
    literal[256..280].fill(7);
    literal[280..].fill(8);
    let distance = [5u8; 30];
    (
        Huffman::new(&literal).expect("fixed literal table is well formed"),
        Huffman::new(&distance).expect("fixed distance table is well formed"),
    )
}

/// Reads a dynamic block's literal and distance tables.
fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(Huffman, Huffman), CompressError> {
    let nlit = 257 + reader.take(5)? as usize;
    let ndist = 1 + reader.take(5)? as usize;
    let ncode = 4 + reader.take(4)? as usize;
    if nlit > 286 || ndist > 30 {
        return Err(CompressError::BadCodeLengths);
    }

    let mut code_lengths = [0u8; 19];
    for i in 0..ncode {
        code_lengths[CODE_LENGTH_ORDER[i]] = reader.take(3)? as u8;
    }
    let code_table = Huffman::new(&code_lengths)?;

    let total = nlit + ndist;
    let mut lengths = vec![0u8; total];
    let mut i = 0;
    while i < total {
        let symbol = code_table.decode(reader)?;
        match symbol {
            0..=15 => {
                lengths[i] = symbol as u8;
                i += 1;
            }
            16 => {
                // Repeat the previous length 3..6 times.
                if i == 0 {
                    return Err(CompressError::BadCodeLengths);
                }
                let previous = lengths[i - 1];
                let repeat = 3 + reader.take(2)? as usize;
                if i + repeat > total {
                    return Err(CompressError::BadCodeLengths);
                }
                lengths[i..i + repeat].fill(previous);
                i += repeat;
            }
            17 => {
                let repeat = 3 + reader.take(3)? as usize;
                if i + repeat > total {
                    return Err(CompressError::BadCodeLengths);
                }
                i += repeat;
            }
            18 => {
                let repeat = 11 + reader.take(7)? as usize;
                if i + repeat > total {
                    return Err(CompressError::BadCodeLengths);
                }
                i += repeat;
            }
            _ => return Err(CompressError::BadCodeLengths),
        }
    }

    Ok((
        Huffman::new(&lengths[..nlit])?,
        Huffman::new(&lengths[nlit..])?,
    ))
}

/// Where the inflater writes its output.
///
/// `Vec<u8>` is the ordinary sink. A caller that needs the output in a buffer
/// of its own -- the client keeps a reply image outside glibc's heap, see
/// `erpl_proto::ImageBuf` -- implements this instead, so the inflater stays
/// free of `unsafe` and of any notion of where memory comes from.
pub trait InflateSink {
    /// Bytes written so far.
    fn len(&self) -> usize;
    /// Whether nothing has been written.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// The byte at `index`, which is below `len()`.
    fn byte_at(&self, index: usize) -> u8;
    /// Appends one byte.
    fn push(&mut self, byte: u8);
    /// Appends `bytes`.
    fn extend_from_slice(&mut self, bytes: &[u8]);
    /// Appends `length` bytes copied from `distance` bytes back, with the
    /// meaning of a byte-at-a-time copy: the source may run into what is
    /// being written, which is how a run is encoded. The caller has checked
    /// `1 <= distance <= len()`.
    ///
    /// The default is that byte loop; a sink that can copy in bulk should,
    /// since back-references are most of a padded table's bytes.
    fn copy_back(&mut self, distance: usize, length: usize) {
        let start = self.len() - distance;
        for k in 0..length {
            let byte = self.byte_at(start + k);
            self.push(byte);
        }
    }
}

/// The bulk form of [`InflateSink::copy_back`] for a buffer that can extend
/// from its own contents: copy in chunks that are whole multiples of
/// `distance`, so every chunk's source lies entirely in bytes already written
/// and the output keeps the period a byte loop would give it. A run of one
/// repeated byte is copied in doubling chunks rather than one byte at a time.
pub fn copy_back_in_chunks(
    len: usize,
    distance: usize,
    length: usize,
    mut extend_from_within: impl FnMut(core::ops::Range<usize>),
) {
    debug_assert!(distance >= 1 && distance <= len);
    let start = len - distance;
    let mut written = len;
    let mut remaining = length;
    while remaining > 0 {
        let period_aligned = (written - start) / distance * distance;
        let n = period_aligned.min(remaining);
        extend_from_within(start..start + n);
        written += n;
        remaining -= n;
    }
}

impl InflateSink for Vec<u8> {
    #[inline]
    fn len(&self) -> usize {
        Vec::len(self)
    }
    #[inline]
    fn byte_at(&self, index: usize) -> u8 {
        self[index]
    }
    #[inline]
    fn push(&mut self, byte: u8) {
        Vec::push(self, byte)
    }
    fn extend_from_slice(&mut self, bytes: &[u8]) {
        Vec::extend_from_slice(self, bytes)
    }
    fn copy_back(&mut self, distance: usize, length: usize) {
        self.reserve(length);
        let len = self.len();
        copy_back_in_chunks(len, distance, length, |range| self.extend_from_within(range));
    }
}

/// Inflates a SAP LZH payload.
///
/// `declared_len` bounds the output, so a corrupt stream cannot be made to
/// allocate without limit.
///
/// The declared length is read from the stream header and so is attacker-
/// controlled up to `u32::MAX`. It caps how much the output may *grow* to (the
/// write path checks it on every symbol), but it must not be *pre-allocated*:
/// a twelve-byte stream declaring four gigabytes would otherwise reserve four
/// gigabytes and abort the process before a single symbol is read. The
/// reservation is therefore bounded by what the compressed input could plausibly
/// expand to, and the vector grows past that only as real output is produced.
pub fn inflate(payload: &[u8], declared_len: usize) -> Result<Vec<u8>, CompressError> {
    inflate_into(payload, declared_len, Vec::with_capacity)
}

/// [`inflate`] into a sink the caller makes: `make` is given the capacity to
/// reserve up front (bounded as `inflate` describes) and returns an empty sink.
pub fn inflate_into<S: InflateSink>(
    payload: &[u8],
    declared_len: usize,
    make: impl FnOnce(usize) -> S,
) -> Result<S, CompressError> {
    let mut reader = BitReader::new(payload);
    // A generous cap on eager reservation: LZH does not exceed this ratio on
    // real data, and anything beyond it is grown into as genuine output
    // arrives, still bounded by `declared_len`.
    const MAX_PREALLOC_RATIO: usize = 64;
    let prealloc = declared_len.min(payload.len().saturating_mul(MAX_PREALLOC_RATIO));
    let mut out = make(prealloc);

    // SAP's `NoBits()`: two bits give a shift of 0-3 further bits, consumed
    // once before the first block. This is the only deviation from RFC 1951,
    // and skipping it desynchronises every subsequent symbol.
    let shift = reader.take(2)?;
    if shift > 0 {
        reader.take(shift)?;
    }

    loop {
        let last = reader.take(1)? == 1;
        let block_type = reader.take(2)? as u8;

        let (literals, distances) = match block_type {
            1 => fixed_tables(),
            2 => dynamic_tables(&mut reader)?,
            // SAP's compressor emits only fixed and dynamic blocks; its own
            // decoder returns CS_E_UNKNOWN_TYPE for anything else.
            other => return Err(CompressError::UnsupportedBlockType { block_type: other }),
        };

        decode_huffman_block(&mut reader, &literals, &distances, &mut out, declared_len)?;

        if last || out.len() >= declared_len {
            break;
        }
    }

    Ok(out)
}

/// Decodes the symbols of one Huffman block into `out`, bounded by `cap`.
///
/// Shared verbatim between the SAP LZH path and the raw-deflate path
/// (`inflate_raw`): a second copy of the literal/match loop is a second thing
/// to get wrong, and the extraction leaves the tuned code path unchanged.
fn decode_huffman_block<S: InflateSink>(
    reader: &mut BitReader<'_>,
    literals: &Huffman,
    distances: &Huffman,
    out: &mut S,
    cap: usize,
) -> Result<(), CompressError> {
    loop {
        let symbol = literals.decode(reader)?;
        match symbol {
            0..=255 => {
                if out.len() >= cap {
                    return Err(CompressError::OutputOverflow { declared: cap });
                }
                out.push(symbol as u8);
            }
            256 => return Ok(()),
            _ => {
                let index = (symbol - 257) as usize;
                if index >= LENGTH_BASE.len() || LENGTH_EXTRA[index] == 99 {
                    return Err(CompressError::InvalidCode);
                }
                let length =
                    LENGTH_BASE[index] as usize + reader.take(LENGTH_EXTRA[index] as u32)? as usize;

                let dist_symbol = distances.decode(reader)? as usize;
                if dist_symbol >= DIST_BASE.len() {
                    return Err(CompressError::InvalidCode);
                }
                let distance = DIST_BASE[dist_symbol] as usize
                    + reader.take(DIST_EXTRA[dist_symbol] as u32)? as usize;

                if distance > out.len() {
                    return Err(CompressError::DistanceTooFar {
                        distance,
                        produced: out.len(),
                    });
                }
                if out.len() + length > cap {
                    return Err(CompressError::OutputOverflow { declared: cap });
                }

                // Copies may overlap -- that overlap is how a run is
                // encoded -- so the sink copies with byte-loop meaning
                // (`InflateSink::copy_back`). `distance` is at least one:
                // `DIST_BASE` starts there.
                out.copy_back(distance, length);
            }
        }
    }
}

/// Inflates a plain RFC 1951 stream: no SAP header, no 2-bit prefix, and no
/// declared output length.
///
/// This is the deflate used inside basXML `0x4002` fields (spec BXML-1); the
/// framing there carries no uncompressed length, so `cap` bounds the output in
/// its place and a corrupt stream still cannot allocate without limit.
///
/// Stored (type 0) blocks are accepted here, unlike in the SAP LZH path:
/// SAP's own compressor never emits them, but zlib — and our stored-block
/// encoder — legitimately can.
pub fn inflate_raw(payload: &[u8], cap: usize) -> Result<Vec<u8>, CompressError> {
    let mut reader = BitReader::new(payload);
    let mut out: Vec<u8> = Vec::new();

    loop {
        let last = reader.take(1)? == 1;
        let block_type = reader.take(2)? as u8;

        match block_type {
            0 => {
                let pos = reader.align_to_byte();
                let header = payload
                    .get(pos..pos + 4)
                    .ok_or(CompressError::UnexpectedEnd)?;
                let len = u16::from_le_bytes([header[0], header[1]]) as usize;
                let nlen = u16::from_le_bytes([header[2], header[3]]);
                if nlen != !(len as u16) {
                    return Err(CompressError::BadCodeLengths);
                }
                let data = payload
                    .get(pos + 4..pos + 4 + len)
                    .ok_or(CompressError::UnexpectedEnd)?;
                if out.len() + len > cap {
                    return Err(CompressError::OutputOverflow { declared: cap });
                }
                out.extend_from_slice(data);
                // `align_to_byte` left the reader empty at `pos`; skip the
                // block header and payload to resume bit reading after it.
                reader.pos = pos + 4 + len;
            }
            1 => {
                let (literals, distances) = fixed_tables();
                decode_huffman_block(&mut reader, &literals, &distances, &mut out, cap)?;
            }
            2 => {
                let (literals, distances) = dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &literals, &distances, &mut out, cap)?;
            }
            other => return Err(CompressError::UnsupportedBlockType { block_type: other }),
        }

        if last {
            return Ok(out);
        }
    }
}

/// Emits `data` as deflate stored (type 0) blocks: valid RFC 1951 with no
/// compressor at all.
///
/// The fallback when [`deflate_fixed`] fails to shrink incompressible data;
/// the a4h server inflates either like any other deflate stream (spec
/// BXML-9).
pub fn deflate_stored(data: &[u8]) -> Vec<u8> {
    // 5 bytes of framing per full 65535-byte block.
    let mut out = Vec::with_capacity(data.len() + data.len() / 65535 * 5 + 5);
    let mut chunks = data.chunks(65535).peekable();
    loop {
        let chunk = chunks.next().unwrap_or(&[]);
        let last = chunks.peek().is_none();
        // BFINAL in bit 0, BTYPE 00 in bits 1-2, then padding to the byte
        // boundary that stored blocks require.
        out.push(u8::from(last));
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
        if last {
            return out;
        }
    }
}

/// LSB-first bit writer, the mirror of [`BitReader`].
struct BitWriter {
    out: Vec<u8>,
    bits: u32,
    count: u32,
}

impl BitWriter {
    /// Writes `n` bits of `value`, LSB first (extra-bit fields and headers).
    fn write(&mut self, value: u32, n: u32) {
        self.bits |= value << self.count;
        self.count += n;
        while self.count >= 8 {
            self.out.push(self.bits as u8);
            self.bits >>= 8;
            self.count -= 8;
        }
    }

    /// Writes a Huffman code, which RFC 1951 packs MSB first.
    fn code(&mut self, code: u32, n: u32) {
        self.write(reverse_bits(code, n), n);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.count > 0 {
            self.out.push(self.bits as u8);
        }
        self.out
    }
}

/// The fixed Huffman code for a literal/length symbol (RFC 1951 §3.2.6).
fn fixed_literal_code(symbol: u16) -> (u32, u32) {
    match symbol {
        0..=143 => (0x30 + symbol as u32, 8),
        144..=255 => (0x190 + symbol as u32 - 144, 9),
        256..=279 => (symbol as u32 - 256, 7),
        _ => (0xc0 + symbol as u32 - 280, 8),
    }
}

/// Emits one length/distance pair with the fixed codes.
fn emit_match(writer: &mut BitWriter, length: usize, distance: usize) {
    // Find the length code by scanning the base table backwards; 28 is the
    // last real code (258), 29/30 are the invalid ones.
    let mut l = 28;
    while LENGTH_BASE[l] as usize > length {
        l -= 1;
    }
    let (code, bits) = fixed_literal_code(257 + l as u16);
    writer.code(code, bits);
    writer.write((length - LENGTH_BASE[l] as usize) as u32, LENGTH_EXTRA[l] as u32);

    let mut d = DIST_BASE.len() - 1;
    while DIST_BASE[d] as usize > distance {
        d -= 1;
    }
    // Fixed distance codes are 5 bits, the symbol itself.
    writer.code(d as u32, 5);
    writer.write((distance - DIST_BASE[d] as usize) as u32, DIST_EXTRA[d] as u32);
}

const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;
const WINDOW: usize = 32768;
/// Positions examined per hash chain. 64 recovers almost all of what an
/// unbounded search finds on basXML's short repeated element runs, without
/// the quadratic blowup on runs of identical bytes.
const MAX_CHAIN: usize = 64;
const HASH_BITS: u32 = 15;

#[inline]
fn hash3(data: &[u8], i: usize) -> usize {
    let v = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], 0]);
    (v.wrapping_mul(0x9e37_79b1) >> (32 - HASH_BITS)) as usize
}

/// Compresses `data` as a single fixed-Huffman (type 1) deflate block.
///
/// Greedy LZ77 over a hash chain: no lazy matching, no dynamic Huffman. On
/// the 19418-byte SET_STATE fixture this reaches within ~25% of the reference
/// library's dynamic-Huffman zlib output, which is entirely sufficient for a
/// wire payload; the priority here is a small, obviously-correct encoder whose
/// output our own inflater and the server both accept (spec BXML-9).
pub fn deflate_fixed(data: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter {
        // Compressible input typically halves; growing once is cheap.
        out: Vec::with_capacity(data.len() / 2 + 16),
        bits: 0,
        count: 0,
    };
    deflate_fixed_into(&mut writer, data);
    writer.finish()
}

/// Writes one fixed-Huffman block into an existing bit writer.
///
/// Split out so [`lzh_compress`] can seed the writer with LZH's two-bit
/// prefix and have the block follow it in the *same* bit stream. Producing
/// the deflate bytes first and shifting them afterwards keeps that stream's
/// own padding bits, so the result carries a spurious trailing byte -- which
/// this library's reader ignores and a stricter one need not.
fn deflate_fixed_into(writer: &mut BitWriter, data: &[u8]) {
    // BFINAL=1, BTYPE=01: one block, whatever the length — Huffman blocks
    // carry no size field.
    writer.write(1, 1);
    writer.write(1, 2);

    let mut head = vec![u32::MAX; 1 << HASH_BITS];
    let mut prev = vec![u32::MAX; data.len()];
    let mut i = 0;
    while i < data.len() {
        let mut best_len = 0;
        let mut best_dist = 0;
        if i + MIN_MATCH <= data.len() {
            let limit = (data.len() - i).min(MAX_MATCH);
            let mut candidate = head[hash3(data, i)];
            let mut chain = MAX_CHAIN;
            // Every indexed position is < i, so the walk only needs the
            // window bound and the chain budget.
            while candidate != u32::MAX && chain > 0 {
                let at = candidate as usize;
                if i - at > WINDOW {
                    break;
                }
                chain -= 1;
                let mut len = 0;
                while len < limit && data[at + len] == data[i + len] {
                    len += 1;
                }
                if len > best_len {
                    best_len = len;
                    best_dist = i - at;
                    if len == limit {
                        break;
                    }
                }
                candidate = prev[at];
            }
        }

        if best_len >= MIN_MATCH {
            emit_match(writer, best_len, best_dist);
            // Index every covered position, or later matches cannot start
            // inside this one; positions too close to the end have no 3-byte
            // hash and are skipped over.
            let end = i + best_len;
            while i < end {
                if i + MIN_MATCH <= data.len() {
                    let h = hash3(data, i);
                    prev[i] = head[h];
                    head[h] = i as u32;
                }
                i += 1;
            }
        } else {
            let (code, bits) = fixed_literal_code(data[i] as u16);
            writer.code(code, bits);
            if i + MIN_MATCH <= data.len() {
                let h = hash3(data, i);
                prev[i] = head[h];
                head[h] = i as u32;
            }
            i += 1;
        }
    }
    let (code, bits) = fixed_literal_code(256);
    writer.code(code, bits);
}

/// Compresses for SAP's LZH, the algorithm-2 form behind a compression header.
///
/// LZH is RFC 1951 with exactly one deviation, and it is the one that makes a
/// plain deflate stream unreadable to it: a leading `NoBits()` -- two bits
/// giving a shift of 0-3 further bits -- consumed once before the first block.
/// Emitting a deflate stream without it desynchronises every symbol after the
/// header, which surfaces as a back-reference into an empty window rather than
/// as a framing error.
///
/// Stored blocks are not an option: SAP's own decoder answers
/// `CS_E_UNKNOWN_TYPE` for any block type but fixed and dynamic, so the
/// incompressible fallback [`deflate_raw`] uses cannot be reached from here.
/// A fixed-Huffman block always encodes, so there is no such fallback to make.
///
/// The shift written is zero, which is legal and simplest: it is a bit budget
/// the compressor may use, not a value the decoder depends on.
pub fn lzh_compress(data: &[u8]) -> Vec<u8> {
    let mut writer = BitWriter {
        out: Vec::with_capacity(data.len() / 2 + 16),
        bits: 0,
        count: 0,
    };
    // NoBits(): a shift of zero, so no further bits follow it. Written into
    // the same bit stream as the block, not prepended to finished bytes: doing
    // it afterwards preserves the block's own padding and leaves a trailing
    // byte that carries nothing. This library's reader stops at the final
    // block and never notices; a decoder that checks for unconsumed input
    // would.
    writer.write(0, 2);
    deflate_fixed_into(&mut writer, data);
    writer.finish()
}

/// Compresses a raw deflate payload for the wire: fixed Huffman when it wins,
/// stored blocks when the data is incompressible.
pub fn deflate_raw(data: &[u8]) -> Vec<u8> {
    let fixed = deflate_fixed(data);
    if fixed.len() < data.len() + 5 {
        fixed
    } else {
        deflate_stored(data)
    }
}
