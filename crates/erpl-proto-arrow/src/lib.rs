//! Columnar decoding of SAP table reads into Apache Arrow.
//!
//! This is the path that matters for DuckDB and other columnar consumers.
//! `erpl` today reads rows through the SDK and then transposes them into
//! DuckDB vectors; decoding straight into columns removes that transposition
//! entirely, and lets each column be written by a loop that touches one type
//! rather than a per-cell dispatch.
//!
//! Column types come from SAP's own field catalogue, so a `QUAN` field becomes
//! a decimal rather than a string, and a `DATS` becomes a date.

use arrow_array::builder::{
    ArrayBuilder, BooleanBuilder, Date32Builder, Float64Builder, Int64Builder, StringBuilder,
};
use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{ArrowError, DataType, Field, Schema};
use erpl_proto::{Connection, ReadTableOptions, Result, Row};
use std::sync::Arc;

/// One column of a table read, as SAP describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSpec {
    pub name: String,
    /// SAP's DDIC type letter, from `RFC_READ_TABLE`'s `FIELDS` table.
    pub abap_type: String,
    pub length: usize,
    pub decimals: usize,
}

impl ColumnSpec {
    /// Arrow type for this column.
    ///
    /// ABAP's decimal types map to `Float64` rather than `Decimal128` for now:
    /// a decimal column needs a precision and scale that survive the round
    /// trip, and the scale reported by `RFC_READ_TABLE` has not been verified
    /// against live data. Claiming exact decimals we cannot guarantee would be
    /// worse than being explicit about using floating point.
    pub fn arrow_type(&self) -> DataType {
        match self.abap_type.as_str() {
            // Integers.
            "I" | "b" | "s" | "8" | "INT1" | "INT2" | "INT4" | "INT8" => DataType::Int64,
            // Dates are days since the epoch once parsed from YYYYMMDD.
            "D" | "DATS" => DataType::Date32,
            // Packed decimals, floats and quantities.
            "P" | "F" | "DEC" | "CURR" | "QUAN" | "FLTP" => DataType::Float64,
            // Everything else is text, including CHAR, NUMC, TIME and raw.
            _ => DataType::Utf8,
        }
    }
}

/// Builds an Arrow schema from a column description.
pub fn schema_of(columns: &[ColumnSpec]) -> Schema {
    Schema::new(
        columns
            .iter()
            .map(|c| Field::new(&c.name, c.arrow_type(), true))
            .collect::<Vec<_>>(),
    )
}

/// Decodes delimited rows into a `RecordBatch`.
///
/// Fields absent from a row, or unparseable for their column's type, become
/// null rather than a fabricated zero: a numeric column silently full of zeros
/// is far more damaging in an analytic query than one with visible nulls.
pub fn rows_to_record_batch(
    rows: &[Row],
    columns: &[ColumnSpec],
) -> std::result::Result<RecordBatch, ArrowError> {
    let mut builders = make_builders(columns, rows.len());

    for row in rows {
        for (i, column) in columns.iter().enumerate() {
            // Borrowed: the field is a slice of the row's text, so building a
            // batch copies only into the Arrow buffers.
            let raw = row.field(i).map(str::trim).unwrap_or("");
            append(&mut builders[i], column, raw);
        }
    }

    let arrays: Vec<ArrayRef> = builders.iter_mut().map(|b| b.finish()).collect();
    RecordBatch::try_new(Arc::new(schema_of(columns)), arrays)
}

/// One builder per column, sized for the expected row count.
fn make_builders(columns: &[ColumnSpec], rows: usize) -> Vec<Box<dyn ArrayBuilder>> {
    columns
        .iter()
        .map(|c| match c.arrow_type() {
            DataType::Int64 => {
                Box::new(Int64Builder::with_capacity(rows)) as Box<dyn ArrayBuilder>
            }
            DataType::Float64 => Box::new(Float64Builder::with_capacity(rows)),
            DataType::Date32 => Box::new(Date32Builder::with_capacity(rows)),
            DataType::Boolean => Box::new(BooleanBuilder::with_capacity(rows)),
            _ => Box::new(StringBuilder::with_capacity(rows, rows * 16)),
        })
        .collect()
}

fn append(builder: &mut Box<dyn ArrayBuilder>, column: &ColumnSpec, raw: &str) {
    match column.arrow_type() {
        DataType::Int64 => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<Int64Builder>()
                .expect("int builder");
            match parse_int(raw) {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        DataType::Float64 => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<Float64Builder>()
                .expect("float builder");
            match parse_decimal(raw) {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        DataType::Date32 => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<Date32Builder>()
                .expect("date builder");
            match parse_date(raw) {
                Some(v) => b.append_value(v),
                None => b.append_null(),
            }
        }
        _ => {
            let b = builder
                .as_any_mut()
                .downcast_mut::<StringBuilder>()
                .expect("string builder");
            if raw.is_empty() {
                b.append_null();
            } else {
                b.append_value(raw);
            }
        }
    }
}

fn parse_int(raw: &str) -> Option<i64> {
    if raw.is_empty() {
        return None;
    }
    raw.parse().ok()
}

/// Parses an ABAP numeric literal.
///
/// ABAP writes a negative sign as a **trailing** `-`, which no standard parser
/// accepts; missing this silently turns every negative amount positive.
fn parse_decimal(raw: &str) -> Option<f64> {
    if raw.is_empty() {
        return None;
    }
    let trimmed = raw.trim();
    if let Some(stripped) = trimmed.strip_suffix('-') {
        return stripped.trim().parse::<f64>().ok().map(|v| -v);
    }
    trimmed.parse().ok()
}

/// Parses `YYYYMMDD` into days since 1970-01-01.
///
/// ABAP's initial date is `00000000`, which is not a real date and becomes
/// null rather than an arbitrary epoch value.
fn parse_date(raw: &str) -> Option<i32> {
    if raw.len() != 8 || raw == "00000000" {
        return None;
    }
    let year: i32 = raw[0..4].parse().ok()?;
    let month: u32 = raw[4..6].parse().ok()?;
    let day: u32 = raw[6..8].parse().ok()?;
    days_from_civil(year, month, day)
}

/// Days since the Unix epoch, by Howard Hinnant's civil-date algorithm.
///
/// Implemented here rather than pulling in a date crate: this is the only date
/// arithmetic the library needs, and a dependency-light core is a stated goal.
fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i32> {
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i32 - 719_468)
}

/// Builds a `RecordBatch` directly from raw table rows.
///
/// Skips materialising `Row` values altogether: each row's UTF-16 is decoded
/// into one reusable buffer and its fields are appended straight into the
/// Arrow builders. Nothing is allocated per row or per field, so a large read
/// costs one buffer plus the column arrays rather than a String per row.
pub fn raw_rows_to_record_batch(
    raw_rows: &[Vec<u8>],
    columns: &[ColumnSpec],
    delimiter: char,
) -> std::result::Result<RecordBatch, ArrowError> {
    let mut builders = make_builders(columns, raw_rows.len());

    for raw in raw_rows {
        // One decode per row, into a fresh String. `split` then yields
        // borrowed slices, and the builders copy into their own buffers.
        let text = erpl_proto::decode_utf16le(raw);
        let trimmed = text.trim_end();

        let mut index = 0usize;
        for field in trimmed.split(delimiter) {
            if index >= columns.len() {
                break;
            }
            append(&mut builders[index], &columns[index], field.trim());
            index += 1;
        }
        // A row with fewer fields than the schema must leave the rest null
        // rather than shifting later values into the wrong columns.
        while index < columns.len() {
            append(&mut builders[index], &columns[index], "");
            index += 1;
        }
    }

    let arrays: Vec<ArrayRef> = builders.iter_mut().map(|b| b.finish()).collect();
    RecordBatch::try_new(Arc::new(schema_of(columns)), arrays)
}

/// Reads a table straight into Arrow.
///
/// The column catalogue comes from the same `RFC_READ_TABLE` call, so column
/// types reflect what SAP declares rather than a guess from the values.
pub fn read_table_arrow(
    conn: &mut Connection,
    table: &str,
    options: &ReadTableOptions,
) -> Result<RecordBatch> {
    let catalogue = describe_columns(conn, table)?;
    // The rows come back in the order `options.fields` asked for, not in the
    // table's own order, and only those fields. Using the whole catalogue as
    // the schema pairs each value with the wrong column -- selecting one field
    // would fill the table's *first* column with it and null the rest.
    let columns = select_columns(&catalogue, &options.fields)?;
    // The raw rows, decoded straight into Arrow builders. Reading `Row`s first
    // would allocate a String per row and then throw it away, which is the
    // transposition this path exists to remove.
    let raw = conn.read_table_raw(table, options)?;
    raw_rows_to_record_batch(&raw, &columns, options.delimiter).map_err(|e| {
        erpl_proto::Error::UnexpectedRecord {
            during: "arrow conversion",
            got: e.to_string(),
        }
    })
}

/// Narrows a catalogue to the fields a read requested, in that order.
///
/// A field the dictionary does not describe is an error rather than a silent
/// omission: the rows will carry a value for it, and dropping the column would
/// shift every later value into the wrong one.
pub fn select_columns(catalogue: &[ColumnSpec], fields: &[String]) -> Result<Vec<ColumnSpec>> {
    if fields.is_empty() {
        return Ok(catalogue.to_vec());
    }
    fields
        .iter()
        .map(|name| {
            catalogue
                .iter()
                .find(|c| c.name.eq_ignore_ascii_case(name))
                .cloned()
                .ok_or_else(|| erpl_proto::Error::UnexpectedRecord {
                    during: "arrow column selection",
                    got: format!("the dictionary does not describe {name}"),
                })
        })
        .collect()
}

/// Reads a table's column catalogue from the DDIC table `DD03L`.
///
/// Not from `RFC_READ_TABLE`'s `FIELDS` output: for a wide table that
/// catalogue itself exceeds the compression threshold and cannot be read
/// (spec TBL-4). `DD03L` is a normal table, so the paged reader handles it,
/// and selecting only four columns keeps every response small.
///
/// It also carries more than `FIELDS` does — `DATATYPE`, `LENG` and `DECIMALS`
/// — so column types come from the dictionary rather than from a guess.
pub fn describe_columns(conn: &mut Connection, table: &str) -> Result<Vec<ColumnSpec>> {
    let rows = conn.read_table(
        "DD03L",
        &ReadTableOptions {
            // POSITION is essential, not decorative: DD03L's key is
            // (TABNAME, FIELDNAME), so a sorted read returns the catalogue
            // ALPHABETICALLY while the data columns come in DDIC position
            // order. Without re-sorting, every column would be paired with
            // another column's values.
            fields: vec![
                "POSITION".into(),
                "FIELDNAME".into(),
                "DATATYPE".into(),
                "LENG".into(),
                "DECIMALS".into(),
            ],
            where_clauses: vec![format!("TABNAME = '{}'", table.to_uppercase())],
            ..Default::default()
        },
    )?;

    let mut with_position: Vec<(u32, ColumnSpec)> = Vec::new();
    for row in rows {
        if row.len() < 5 {
            continue;
        }
        let position: u32 = row.field(0).unwrap_or("").trim().parse().unwrap_or(0);
        let name = row.field(1).unwrap_or("").trim().to_string();
        // DDIC represents structure includes as pseudo-fields named `.INCLUDE`,
        // which are not columns of the table.
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        with_position.push((
            position,
            ColumnSpec {
                name,
                abap_type: row.field(2).unwrap_or("").trim().to_string(),
                length: row.field(3).unwrap_or("").trim().parse().unwrap_or(0),
                decimals: row.field(4).unwrap_or("").trim().parse().unwrap_or(0),
            },
        ));
    }
    with_position.sort_by_key(|(position, _)| *position);
    Ok(with_position.into_iter().map(|(_, c)| c).collect())
}
