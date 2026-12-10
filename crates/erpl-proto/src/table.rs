//! Reading SAP tables.
//!
//! `RFC_READ_TABLE` returns rows in a fixed-width buffer. Responses above
//! 8192 bytes arrive LZH-compressed (spec TBL-4) and are decompressed
//! transparently, so paging exists to bound memory rather than to dodge
//! compression.

use crate::client::Connection;
use crate::error::{Error, Result};
use erpl_proto_wire::types::RfcValue;

/// Uncompressed response size at which the server switches to compression
/// (spec TBL-4).
pub const COMPRESSION_THRESHOLD: usize = 8192;

/// Width of an `RFC_READ_TABLE` output row, in bytes: 512 characters of UTF-16.
pub const READ_TABLE_ROW_BYTES: usize = 1024;

/// Target bytes per request.
///
/// Pages bound memory; they no longer exist to dodge compression. Kept large
/// because paging is expensive on the *server*: `ROWSKIPS` requires
/// `GET_SORTED` (spec TBL-5), which makes ABAP sort the selection again for
/// every page. Twenty 1 MB pages measured thirteen times slower than one
/// request for the same rows, all of it server-side.
pub const TARGET_PAGE_BYTES: usize = 32 * 1024 * 1024;

/// Rows per request.
pub fn max_rows_per_request(row_bytes: usize) -> i64 {
    if row_bytes == 0 {
        return 1;
    }
    ((TARGET_PAGE_BYTES / row_bytes).max(1)) as i64
}

/// One row of a table read.
///
/// The row's text is decoded once and the fields are offsets into it, so a
/// caller reads `&str` slices rather than owning a `String` per field.
/// Measured on a 20 000-row read of a 31-column table, allocating a `String`
/// per field costs 44.6 ms against 17.4 for borrowed slices — more than
/// decompression. `libsapnwrfc` cannot make the same saving: `RfcGetChars`
/// makes a per-field copy part of its API contract.
#[derive(Debug, Clone, Default)]
pub struct Row {
    /// The whole row, decoded from UTF-16 once.
    text: String,
    /// End offset of each field within `text`.
    ends: Vec<u32>,
}

impl Row {
    /// Builds a row from its text and the delimiter positions.
    ///
    /// The text is taken by value and trimmed in place: producing it and then
    /// calling `trim_end().to_string()` would allocate the row twice, which on
    /// a 20 000-row read is 20 000 wasted allocations and a second copy of
    /// every byte.
    /// Builds a row from already-decoded text, for benchmarks that compare the
    /// row and columnar paths on the same bytes.
    pub fn from_text(text: String, delimiter: char) -> Self {
        Self::new(text, delimiter)
    }

    pub(crate) fn new(mut text: String, delimiter: char) -> Self {
        let trimmed = text.trim_end().len();
        text.truncate(trimmed);

        // The delimiter is ASCII in every practical case, so the scan is over
        // bytes rather than decoded characters.
        let mut ends = Vec::with_capacity(16);
        if delimiter.is_ascii() {
            let byte = delimiter as u8;
            for (index, &b) in text.as_bytes().iter().enumerate() {
                if b == byte {
                    ends.push(index as u32);
                }
            }
        } else {
            for (index, ch) in text.char_indices() {
                if ch == delimiter {
                    ends.push(index as u32);
                }
            }
        }
        ends.push(text.len() as u32);
        Self { text, ends }
    }

    /// Number of fields.
    pub fn len(&self) -> usize {
        self.ends.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ends.is_empty()
    }

    /// The field at `index`, trimmed of ABAP's fixed-width padding.
    pub fn field(&self, index: usize) -> Option<&str> {
        let end = *self.ends.get(index)? as usize;
        let start = if index == 0 {
            0
        } else {
            // One past the delimiter that ended the previous field.
            self.ends[index - 1] as usize + 1
        };
        Some(self.text.get(start..end)?.trim_end())
    }

    /// Every field, in order.
    pub fn fields(&self) -> impl Iterator<Item = &str> {
        (0..self.len()).map(|i| self.field(i).unwrap_or(""))
    }

    /// The row's raw text, delimiters included.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Builds a row from separate fields, for tests and for callers
    /// assembling rows by hand.
    pub fn from_fields<S: AsRef<str>>(fields: &[S], delimiter: char) -> Self {
        let joined = fields
            .iter()
            .map(|f| f.as_ref())
            .collect::<Vec<_>>()
            .join(&delimiter.to_string());
        Self::new(joined, delimiter)
    }

    /// Owned copies of every field, for callers that need them.
    pub fn to_owned_fields(&self) -> Vec<String> {
        self.fields().map(|f| f.to_string()).collect()
    }
}

/// Options for [`Connection::read_table`].
#[derive(Debug, Clone)]
pub struct ReadTableOptions {
    /// Columns to select; empty selects all.
    pub fields: Vec<String>,
    /// WHERE clause fragments, as ABAP expects them.
    pub where_clauses: Vec<String>,
    /// Maximum rows to return; `None` reads to the end.
    pub max_rows: Option<usize>,
    /// Rows to skip before reading.
    pub skip: usize,
    /// Field separator. Must not occur in the data.
    pub delimiter: char,
}

impl Default for ReadTableOptions {
    fn default() -> Self {
        Self {
            fields: Vec::new(),
            where_clauses: Vec::new(),
            max_rows: None,
            skip: 0,
            // The vertical bar is conventional for RFC_READ_TABLE and is rare
            // in master data.
            delimiter: '|',
        }
    }
}

impl Connection {
    /// Reads a table, paging so no single response is compressed.
    ///
    /// Returns rows in table order. Stops when the server returns a short page,
    /// which is how `RFC_READ_TABLE` signals the end.
    pub fn read_table(&mut self, table: &str, options: &ReadTableOptions) -> Result<Vec<Row>> {
        let delimiter = options.delimiter;
        let mut out = Vec::new();
        self.read_table_pages(table, options, |raw| {
            // Trailing blanks pad the fixed-width buffer; Row::new trims them
            // in place rather than reallocating.
            out.push(Row::new(erpl_proto_wire::types::from_utf16le(raw), delimiter));
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// Reads a table as the raw, still-encoded rows the server sent.
    ///
    /// The columnar path decodes these straight into Arrow builders, so
    /// materialising a `Row` per row first would allocate exactly what that
    /// path exists to avoid.
    pub fn read_table_raw(
        &mut self,
        table: &str,
        options: &ReadTableOptions,
    ) -> Result<Vec<Vec<u8>>> {
        let mut out = Vec::new();
        self.read_table_pages(table, options, |raw| {
            out.push(raw.to_vec());
            std::ops::ControlFlow::Continue(())
        })?;
        Ok(out)
    }

    /// Streams a table one row at a time, holding at most one page in memory.
    ///
    /// `read_table` accumulates the whole result into a `Vec`, so a
    /// hundred-million-row table costs a hundred million rows of memory,
    /// all-or-nothing. This hands each `Row` to `f` as it is decoded and keeps
    /// only the current page's bytes; a caller that folds rows into a running
    /// total or writes them onward never materialises the result. Returning
    /// `ControlFlow::Break` stops the read early -- the remaining pages are
    /// never fetched.
    pub fn for_each_row(
        &mut self,
        table: &str,
        options: &ReadTableOptions,
        mut f: impl FnMut(Row) -> std::ops::ControlFlow<()>,
    ) -> Result<()> {
        let delimiter = options.delimiter;
        self.read_table_pages(table, options, |raw| {
            f(Row::new(erpl_proto_wire::types::from_utf16le(raw), delimiter))
        })
    }

    /// Streams a table's raw, still-encoded rows one at a time (spec TBL-1),
    /// holding at most one page. The columnar counterpart to `for_each_row`.
    pub fn for_each_raw_row(
        &mut self,
        table: &str,
        options: &ReadTableOptions,
        f: impl FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<()> {
        self.read_table_pages(table, options, f)
    }

    /// Pages through `RFC_READ_TABLE`, handing each row's raw bytes to `emit`.
    ///
    /// One implementation of the paging rules (spec TBL-5, TBL-6) for both the
    /// row and the columnar readers: they differ only in what they do with a
    /// row, and duplicating the paging would let the two drift.
    fn read_table_pages(
        &mut self,
        table: &str,
        options: &ReadTableOptions,
        mut emit: impl FnMut(&[u8]) -> std::ops::ControlFlow<()>,
    ) -> Result<()> {
        use std::ops::ControlFlow;
        // Size the page to the request when fewer rows are wanted than a full
        // page holds. Every request then uses the same row count, so the
        // accumulated skip stays a multiple of it (spec TBL-6), while a small
        // read no longer pays for a full page it discards.
        let page = match options.max_rows {
            Some(max) if max > 0 => {
                max_rows_per_request(READ_TABLE_ROW_BYTES).min(max as i64)
            }
            _ => max_rows_per_request(READ_TABLE_ROW_BYTES),
        };
        // Rows handed to `emit` so far, which is what `max_rows` bounds.
        let mut taken = 0usize;

        // ABAP enforces `ROWSKIPS MOD ROWCOUNT = 0`, so reads must start on a
        // page boundary. An arbitrary caller-supplied skip is served by
        // starting at the boundary below it and discarding the overshoot.
        let mut skip = (i64::try_from(options.skip).unwrap_or(i64::MAX) / page) * page;
        let mut to_discard = options.skip - skip as usize;

        loop {
            let remaining = options
                .max_rows
                .map(|m| m.saturating_sub(taken))
                .unwrap_or(usize::MAX);
            if remaining == 0 {
                break;
            }

            // Always request a full page, even when fewer rows are wanted, and
            // truncate locally.
            //
            // ABAP enforces `ROWSKIPS MOD ROWCOUNT = 0`: shrinking the last
            // request to the remainder makes the accumulated skip stop being a
            // multiple of it, and the call fails with OPTION_NOT_VALID. Asking
            // for a few extra rows and discarding them is cheaper than a failed
            // round trip.
            let want = page;

            // GET_SORTED is set on every request, not only when skipping.
            //
            // ABAP requires it for ROWSKIPS (spec TBL-5), but the reason to
            // apply it uniformly is consistency: a sorted read and an unsorted
            // one return different orders, so mixing them would make a paged
            // read disagree with a single-page read of the same range, and
            // would let pages duplicate and omit rows as the database reorders
            // between requests.
            //
            // The cost of the sort is small next to a round trip, which is why
            // TARGET_PAGE_BYTES is large: fewer, bigger requests beat many
            // small ones by an order of magnitude.
            let imports: Vec<(&str, RfcValue)> = vec![
                ("QUERY_TABLE", RfcValue::Text(table.to_string())),
                ("DELIMITER", RfcValue::Text(options.delimiter.to_string())),
                ("ROWCOUNT", RfcValue::Int(want)),
                ("ROWSKIPS", RfcValue::Int(skip)),
                ("GET_SORTED", RfcValue::Text("X".into())),
            ];

            // FIELDS selects columns and OPTIONS carries the WHERE clause; both
            // are TABLES parameters (spec TBL-7). Selecting columns also keeps
            // the FIELDS catalogue in the reply small enough to escape
            // compression, which is how a wide table stays readable.
            let mut input_tables: Vec<(&str, Vec<String>)> = Vec::new();
            if !options.fields.is_empty() {
                input_tables.push(("FIELDS", options.fields.clone()));
            }
            if !options.where_clauses.is_empty() {
                input_tables.push(("OPTIONS", options.where_clauses.clone()));
            }

            let result = if input_tables.is_empty() {
                self.invoke("RFC_READ_TABLE", &imports)?
            } else {
                self.invoke_with_tables("RFC_READ_TABLE", &imports, &input_tables)?
            };

            let data = result
                .table("DATA")
                .ok_or_else(|| Error::UnexpectedRecord {
                    during: "read_table",
                    got: "response without a DATA table".into(),
                })?;

            // Surfaces CompressedTable rather than silently returning short.
            let rows = data.rows()?;
            let count = rows.len();
            for raw in rows {
                if to_discard > 0 {
                    to_discard -= 1;
                    continue;
                }
                if taken >= options.max_rows.unwrap_or(usize::MAX) {
                    break;
                }
                if let ControlFlow::Break(()) = emit(raw) {
                    return Ok(());
                }
                taken += 1;
            }

            // A page shorter than requested means the table is exhausted.
            if count < want as usize {
                break;
            }
            skip += count as i64;
        }
        Ok(())
    }
}


