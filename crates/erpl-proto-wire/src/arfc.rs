//! `ARFC_DEST_SHIP` — the wire form of a queued (background) call.
//!
//! See `docs/spec/09-transactions.md`, TXN-3.
//!
//! `CALL FUNCTION ... IN BACKGROUND TASK` does not send the call. The call is
//! serialised and handed to `ARFC_DEST_SHIP`, which stores it against a TID for
//! the server to execute later. Two tables carry it: `STATE` describes the unit
//! of work, `DATA` carries the call itself.
//!
//! The surprise in `DATA` is that the payload is **an ordinary RFC_PRO field
//! sequence** — the very encoding used for a live call, terminated by the same
//! `0xffff` marker and then NUL-padded to the row width. Nothing new had to be
//! invented to build it; the call encoder produces it directly.

use crate::cpic::{ProWriter, Tag};
use crate::types::utf16le;

/// Width of a `STATE` row, in bytes.
pub const STATE_ROW_BYTES: usize = 972;
/// Width of a `DATA` row, in bytes.
pub const DATA_ROW_BYTES: usize = 1918;

/// Destination an external client names for itself.
pub const EXTERNAL_DEST: &str = "EXTERNAL";

// Character offsets within a STATE row. Every other position is a blank, and
// the last twenty characters are NUL rather than blank -- both reproduced from
// the capture rather than guessed, since a field landing at the wrong offset
// would be read as part of its neighbour.
const STATE_TID: (usize, usize) = (0, 24);
const STATE_DEST: (usize, usize) = (24, 56);
const STATE_COUNTER: (usize, usize) = (56, 72);
const STATE_FUNCTION: (usize, usize) = (72, 102);
const STATE_TIMESTAMP: (usize, usize) = (103, 117);
const STATE_HOST: (usize, usize) = (153, 211);
const STATE_PROGRAM: (usize, usize) = (211, 255);
/// `I` for a unit held in an inbound queue (spec TXN-5).
const STATE_QUEUE_KIND: (usize, usize) = (255, 256);
const STATE_QUEUE: (usize, usize) = (256, 280);
/// Characters in a STATE row.
const STATE_CHARS: usize = STATE_ROW_BYTES / 2;
/// Where the row stops being blank-padded and becomes NUL-padded.
const STATE_NUL_FROM: usize = 466;

// The DATA row's leading characters, then a four-byte prefix, then the call.
const DATA_TID: (usize, usize) = (0, 24);
const DATA_DEST: (usize, usize) = (24, 56);
const DATA_COUNTER: (usize, usize) = (56, 64);
/// Byte offset at which the serialised call begins.
const DATA_PAYLOAD: usize = 128;
/// Four bytes between the character header and the call: the row's sequence
/// number within the call, from 1 (spec TXN-4). A one-row, one-call capture
/// shows 1 here, which is also the counter -- two calls in one unit tell them
/// apart.
const DATA_PREFIX_LEN: usize = 4;
/// Bytes of the call one `DATA` row carries. The row has room for one more,
/// which the reference always leaves NUL (spec TXN-4).
pub const DATA_PAYLOAD_PER_ROW: usize = DATA_ROW_BYTES - DATA_PAYLOAD - DATA_PREFIX_LEN - 1;

/// One input table of a call.
#[derive(Debug, Clone)]
pub struct TableInput {
    pub name: String,
    pub rows: TableRows,
    /// Row width in bytes, from the parameter's declared length.
    pub row_bytes: usize,
}

/// Bytes a table image can be shared as: a `Vec<u8>`, or a buffer of the
/// caller's own (the client keeps reply images outside glibc's heap, see
/// `erpl_proto::ImageBuf`).
pub trait SharedBytes: AsRef<[u8]> + core::fmt::Debug + Send + Sync {}

impl<T: AsRef<[u8]> + core::fmt::Debug + Send + Sync> SharedBytes for T {}

/// The two shapes a table row comes in.
///
/// Almost every ABAP table is characters, blank-padded to the row width. A few
/// carry a binary payload instead — `ARFC_DEST_SHIP`'s `DATA` is one, and it is
/// NUL-padded — so the padding rule follows the row kind rather than being
/// assumed.
#[derive(Debug, Clone)]
pub enum TableRows {
    Text(Vec<String>),
    Raw(Vec<Vec<u8>>),
    /// `len` rows `stride` bytes apart in one shared buffer: a table a caller
    /// already holds as an image goes out without a copy per row (issue #65).
    Image {
        image: std::sync::Arc<dyn SharedBytes>,
        stride: usize,
        len: usize,
    },
}

impl TableRows {
    pub fn len(&self) -> usize {
        match self {
            TableRows::Text(rows) => rows.len(),
            TableRows::Raw(rows) => rows.len(),
            TableRows::Image { len, .. } => *len,
        }
    }

    /// The rows of an image or of raw images, each as its own bytes, as
    /// stored -- not yet padded to the declared width. `None` for text rows.
    pub fn images(&self) -> Option<Box<dyn Iterator<Item = &[u8]> + '_>> {
        match self {
            TableRows::Text(_) => None,
            TableRows::Raw(rows) => Some(Box::new(rows.iter().map(Vec::as_slice))),
            TableRows::Image { image, stride, len } => {
                let stride = (*stride).max(1);
                let bytes: &[u8] = (**image).as_ref();
                Some(Box::new(bytes[..stride * *len].chunks(stride)))
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Writes a call's input tables (spec TBL-7).
///
/// Shared between a live call and a queued one: the payload `ARFC_DEST_SHIP`
/// carries is the same field sequence, so a table inside it is encoded exactly
/// as a table on the wire. Having one implementation is what keeps that true.
pub fn write_tables(writer: &mut ProWriter, tables: &[TableInput]) -> Result<(), TableError> {
    write(writer, tables, true)
}

/// The tables of a callback's answer (spec CB-7): the same fields as a call's,
/// without the `TableRowCount` (0x0330) ordinal -- SAP's library sends none
/// there, and the answer is pinned byte for byte against it.
pub fn write_answer_tables(
    writer: &mut ProWriter,
    tables: &[TableInput],
) -> Result<(), TableError> {
    write(writer, tables, false)
}

fn write(writer: &mut ProWriter, tables: &[TableInput], numbered: bool) -> Result<(), TableError> {
    for (index, table) in tables.iter().enumerate() {
        // The header declares the row width and count as u32. A value that
        // does not fit would be written truncated beside content encoded from
        // the full one, which desynchronises the receiver's row splitting.
        let row_bytes = u32::try_from(table.row_bytes).map_err(|_| TableError::TooLarge {
            what: "row width",
            value: table.row_bytes,
        })?;
        let row_count = u32::try_from(table.rows.len()).map_err(|_| TableError::TooLarge {
            what: "row count",
            value: table.rows.len(),
        })?;

        writer.push(Tag::TABLE_NAME, &utf16le(&table.name));
        if numbered {
            writer.push(Tag::TABLE_ROW_COUNT, &((index + 1) as u32).to_be_bytes());
        }

        let mut header = Vec::with_capacity(8);
        header.extend_from_slice(&row_bytes.to_be_bytes());
        header.extend_from_slice(&row_count.to_be_bytes());
        writer.push(Tag::TABLE_HEADER, &header);

        for row in wire_rows(table) {
            writer.push(Tag::TABLE_CONTENT, &row);
        }
    }
    Ok(())
}

/// Writes a shipped call's tables (spec BGR-15, TXN-6): name, header, rows --
/// without the `0x0330` index a live call carries after the name.
pub fn write_shipped_tables(
    writer: &mut ProWriter,
    tables: &[TableInput],
) -> Result<(), TableError> {
    for table in tables {
        let row_bytes = u32::try_from(table.row_bytes).map_err(|_| TableError::TooLarge {
            what: "row width",
            value: table.row_bytes,
        })?;
        let row_count = u32::try_from(table.rows.len()).map_err(|_| TableError::TooLarge {
            what: "row count",
            value: table.rows.len(),
        })?;
        writer.push(Tag::TABLE_NAME, &utf16le(&table.name));
        let mut header = Vec::with_capacity(8);
        header.extend_from_slice(&row_bytes.to_be_bytes());
        header.extend_from_slice(&row_count.to_be_bytes());
        writer.push(Tag::TABLE_HEADER, &header);
        for row in encode_rows(table) {
            writer.push(Tag::TABLE_CONTENT, &row);
        }
    }
    Ok(())
}

/// The wire image of a table's rows, padded to the declared width.
///
/// Shared with the reply decoder rather than being private to the writer: a
/// table the call sent comes back as a *delta* against those rows (spec
/// TBL-10), so the decoder has to reconstruct exactly the bytes that went out.
/// Encoding them twice would let the two drift apart.
pub fn encode_rows(table: &TableInput) -> Vec<Vec<u8>> {
    wire_rows(table).map(std::borrow::Cow::into_owned).collect()
}

/// The rows as they go on the wire, borrowed where a row is already exactly
/// the declared width: an image table at its declared stride is written
/// straight from its buffer.
pub fn wire_rows(table: &TableInput) -> Box<dyn Iterator<Item = std::borrow::Cow<'_, [u8]>> + '_> {
    use std::borrow::Cow;
    let width = table.row_bytes;
    match (&table.rows, table.rows.images()) {
        (TableRows::Text(_), _) | (_, None) => {
            Box::new(text_rows(table).into_iter().map(Cow::Owned))
        }
        (_, Some(rows)) => Box::new(rows.map(move |row| {
            // Truncated as well as padded: an overlong row would make the
            // content stream disagree with the width just declared, and the
            // receiver splits by that width.
            if row.len() == width {
                Cow::Borrowed(row)
            } else {
                let mut padded = row[..row.len().min(width)].to_vec();
                padded.resize(width, 0);
                Cow::Owned(padded)
            }
        })),
    }
}

fn text_rows(table: &TableInput) -> Vec<Vec<u8>> {
    match &table.rows {
        TableRows::Text(rows) => {
            // Rows are fixed-width, and ABAP measures that width in UTF-16
            // code units. Counting `char`s instead lets one character
            // outside the basic multilingual plane push a row two bytes
            // over its declared width.
            let width = table.row_bytes / 2;
            rows.iter()
                .map(|row| {
                    let mut units: Vec<u16> = row.encode_utf16().take(width).collect();
                    units.resize(width, b' ' as u16);
                    to_bytes(&units)
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// A table that cannot be described by the wire header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TableError {
    TooLarge { what: &'static str, value: usize },
}

impl core::fmt::Display for TableError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TableError::TooLarge { what, value } => write!(
                f,
                "table {what} of {value} does not fit the wire header's u32"
            ),
        }
    }
}

impl core::error::Error for TableError {}

/// A queued call that could not be serialised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArfcError {
    Table(TableError),
    Pro(crate::cpic::ProError),
}

impl core::fmt::Display for ArfcError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ArfcError::Table(e) => write!(f, "{e}"),
            ArfcError::Pro(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for ArfcError {}

/// Builds the `STATE` row describing a unit of work.
pub fn state_row(tid: &str, function: &str, host: &str, program: &str, counter: u32) -> Vec<u8> {
    state_row_to(tid, EXTERNAL_DEST, function, host, program, counter)
}

/// Builds the `STATE` row for a unit of work aimed at a named destination.
///
/// `EXTERNAL` means "queued by an external client for this system to run".
/// Any other name is an RFC destination, and the system runs the call *there*
/// — which is how a queued call reaches a registered server.
pub fn state_row_to(
    tid: &str,
    destination: &str,
    function: &str,
    host: &str,
    program: &str,
    counter: u32,
) -> Vec<u8> {
    state_row_queued(tid, destination, function, host, program, counter, None)
}

/// Builds the `STATE` row for a unit of work, queued (qRFC) when `queue` is
/// given (spec TXN-5): `I` at character 255 and the queue name after it. A
/// unit with a queue is otherwise shipped exactly like an unqueued one.
pub fn state_row_queued(
    tid: &str,
    destination: &str,
    function: &str,
    host: &str,
    program: &str,
    counter: u32,
    queue: Option<&str>,
) -> Vec<u8> {
    // Built in UTF-16 code units rather than `char`s. ABAP counts units, and a
    // character outside the basic multilingual plane occupies two of them — so
    // a row laid out by `char` would be one unit short for every such
    // character, shifting every field after it.
    let mut chars: Vec<u16> = vec![b' ' as u16; STATE_CHARS];
    put(&mut chars, STATE_TID, tid);
    put(&mut chars, STATE_DEST, destination);
    put(&mut chars, STATE_COUNTER, &format!("{counter:08}"));
    put(&mut chars, STATE_FUNCTION, function);
    // The reference implementation sends all zeros here rather than a real
    // timestamp; the server stamps its own.
    put(&mut chars, STATE_TIMESTAMP, "00000000000000");
    put(&mut chars, STATE_HOST, host);
    put(&mut chars, STATE_PROGRAM, program);
    if let Some(queue) = queue {
        put(&mut chars, STATE_QUEUE_KIND, "I");
        put(&mut chars, STATE_QUEUE, queue);
    }
    for c in chars.iter_mut().skip(STATE_NUL_FROM) {
        *c = 0;
    }
    to_bytes(&chars)
}

/// Builds the `DATA` row carrying a serialised call that fits one row.
///
/// `payload` is an RFC_PRO field sequence: exactly what the call encoder
/// produces, minus the message-length trailer, which belongs to the outer
/// record and not to this one.
pub fn data_row(tid: &str, payload: &[u8], counter: u32) -> Vec<u8> {
    data_row_to(tid, EXTERNAL_DEST, payload, counter)
}

/// Builds the first `DATA` row for a unit of work aimed at a named destination.
///
/// Only the first [`DATA_PAYLOAD_PER_ROW`] bytes of `payload` are taken; use
/// [`data_rows_to`] for a call of any size.
pub fn data_row_to(tid: &str, destination: &str, payload: &[u8], counter: u32) -> Vec<u8> {
    let take = payload.len().min(DATA_PAYLOAD_PER_ROW);
    data_row_with_sequence(tid, destination, &payload[..take], counter, 1)
}

/// Builds every `DATA` row of one call (spec TXN-4).
///
/// The call is one byte stream cut every [`DATA_PAYLOAD_PER_ROW`] bytes,
/// regardless of where a field or character falls. Every row repeats the
/// character header with the call's `counter`, and numbers itself from 1. Rows
/// are returned unpadded; the table encoder NUL-pads them to the row width,
/// which also supplies each full row's unused last byte.
pub fn data_rows_to(tid: &str, destination: &str, payload: &[u8], counter: u32) -> Vec<Vec<u8>> {
    if payload.is_empty() {
        return vec![data_row_with_sequence(
            tid,
            destination,
            payload,
            counter,
            1,
        )];
    }
    payload
        .chunks(DATA_PAYLOAD_PER_ROW)
        .zip(1u32..)
        .map(|(chunk, sequence)| data_row_with_sequence(tid, destination, chunk, counter, sequence))
        .collect()
}

fn data_row_with_sequence(
    tid: &str,
    destination: &str,
    chunk: &[u8],
    counter: u32,
    sequence: u32,
) -> Vec<u8> {
    let mut chars: Vec<u16> = vec![b' ' as u16; DATA_PAYLOAD / 2];
    put(&mut chars, DATA_TID, tid);
    put(&mut chars, DATA_DEST, destination);
    put(&mut chars, DATA_COUNTER, &format!("{counter:08}"));

    let mut row = to_bytes(&chars);
    row.extend_from_slice(&sequence.to_be_bytes()[..DATA_PREFIX_LEN]);
    row.extend_from_slice(chunk);
    row
}

/// Whether a serialised call fits one `DATA` row.
pub fn fits_one_row(payload_len: usize) -> bool {
    payload_len <= DATA_PAYLOAD_PER_ROW
}

/// Serialises a call the way a `DATA` row carries it.
///
/// The field order is the call encoder's, minus the `RequestedOutput` names: a
/// queued call returns nothing, so naming outputs would be meaningless.
pub fn serialise_call(
    function: &str,
    kernel: &str,
    imports: &[(String, Vec<u8>)],
    tables: &[TableInput],
) -> Result<Vec<u8>, ArfcError> {
    let mut writer = ProWriter::continuation();
    write_call(&mut writer, function, kernel, imports, tables)?;
    writer.finish().map_err(ArfcError::Pro)
}

/// Serialises a call the way the reference ships it in `DATA`: the caller's
/// session preamble, then the call record (spec TXN-6).
///
/// The server runs the call later in a session of its own and restores the
/// caller's attributes from the preamble; a module that asks for them --
/// `IDOC_INBOUND_ASYNCHRONOUS` asks for the caller's codepage -- fails without.
pub fn serialise_queued_call(
    function: &str,
    kernel: &str,
    imports: &[(String, Vec<u8>)],
    tables: &[TableInput],
    nonce: &[u8; 16],
    identity: &crate::bgrfc::ClientIdentity,
) -> Result<Vec<u8>, ArfcError> {
    let mut writer = ProWriter::continuation();
    crate::bgrfc::write_session_preamble(&mut writer, nonce, identity);
    write_call(&mut writer, function, kernel, imports, tables)?;
    writer.finish().map_err(ArfcError::Pro)
}

fn write_call(
    writer: &mut ProWriter,
    function: &str,
    kernel: &str,
    imports: &[(String, Vec<u8>)],
    tables: &[TableInput],
) -> Result<(), ArfcError> {
    writer
        .push(Tag(0x0502), &[])
        .push(Tag::KERNEL, &utf16le(kernel))
        .push(Tag::FUNCTION, &utf16le(function));
    for (name, value) in imports {
        writer
            .push(Tag::PARAMETER_NAME, &utf16le(name))
            .push(Tag::PARAMETER_VALUE, value);
    }
    write_shipped_tables(writer, tables).map_err(ArfcError::Table)
}

/// Writes `value` into a fixed-width character field, blank-padded, truncating
/// anything that does not fit — which is what ABAP itself does to an
/// over-long value in a fixed-width field.
fn put(chars: &mut [u16], (start, end): (usize, usize), value: &str) {
    for (slot, unit) in chars[start..end].iter_mut().zip(value.encode_utf16()) {
        *slot = unit;
    }
}

/// Little-endian bytes of a UTF-16 sequence.
fn to_bytes(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for unit in units {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}
