//! Offline tests for the columnar conversion rules.

use arrow_array::{Array, Date32Array, Float64Array, Int64Array, StringArray};
use arrow_schema::DataType;
use erpl_proto::Row;
use erpl_proto_arrow::{rows_to_record_batch, schema_of, ColumnSpec};

fn col(name: &str, abap_type: &str) -> ColumnSpec {
    ColumnSpec {
        name: name.into(),
        abap_type: abap_type.into(),
        length: 10,
        decimals: 2,
    }
}

fn row(fields: &[&str]) -> Row {
    Row::from_fields(fields, '|')
}

#[test]
fn maps_abap_types_to_arrow_types() {
    for (abap, expected) in [
        ("C", DataType::Utf8),
        ("N", DataType::Utf8),
        ("I", DataType::Int64),
        ("INT4", DataType::Int64),
        ("D", DataType::Date32),
        ("DATS", DataType::Date32),
        ("P", DataType::Float64),
        ("CURR", DataType::Float64),
        ("QUAN", DataType::Float64),
        ("X", DataType::Utf8),
    ] {
        assert_eq!(col("F", abap).arrow_type(), expected, "type {abap}");
    }
}

#[test]
fn builds_a_schema_with_nullable_columns() {
    let schema = schema_of(&[col("A", "C"), col("B", "I")]);
    assert_eq!(schema.fields().len(), 2);
    assert_eq!(schema.field(0).name(), "A");
    assert!(schema.field(0).is_nullable());
}

#[test]
fn decodes_a_mixed_batch() {
    let columns = vec![col("NAME", "C"), col("COUNT", "I"), col("AMOUNT", "CURR")];
    let rows = vec![row(&["alpha", "3", "12.50"]), row(&["beta", "-7", "0.01"])];

    let batch = rows_to_record_batch(&rows, &columns).expect("batch");
    assert_eq!(batch.num_rows(), 2);
    assert_eq!(batch.num_columns(), 3);

    let names = batch.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(names.value(0), "alpha");
    let counts = batch.column(1).as_any().downcast_ref::<Int64Array>().unwrap();
    assert_eq!(counts.value(1), -7);
    let amounts = batch.column(2).as_any().downcast_ref::<Float64Array>().unwrap();
    assert_eq!(amounts.value(0), 12.50);
}

/// ABAP writes a negative sign as a TRAILING '-'. Missing this turns every
/// negative amount positive, which no test on positive values would catch.
#[test]
fn parses_abap_trailing_minus_signs() {
    let columns = vec![col("AMOUNT", "CURR")];
    let rows = vec![row(&["123.45-"]), row(&["123.45"]), row(&["  99- "])];
    let batch = rows_to_record_batch(&rows, &columns).expect("batch");
    let amounts = batch.column(0).as_any().downcast_ref::<Float64Array>().unwrap();
    assert_eq!(amounts.value(0), -123.45);
    assert_eq!(amounts.value(1), 123.45);
    assert_eq!(amounts.value(2), -99.0);
}

#[test]
fn parses_abap_dates() {
    let columns = vec![col("WHEN", "DATS")];
    let rows = vec![
        row(&["19700101"]),
        row(&["20260811"]),
        row(&["00000000"]),
        row(&["garbage"]),
    ];
    let batch = rows_to_record_batch(&rows, &columns).expect("batch");
    let dates = batch.column(0).as_any().downcast_ref::<Date32Array>().unwrap();
    assert_eq!(dates.value(0), 0, "the epoch is day zero");
    assert_eq!(dates.value(1), 20676, "2026-08-11");
    // ABAP's initial date is not a real date.
    assert!(dates.is_null(2), "00000000 should be null, not 0");
    assert!(dates.is_null(3), "unparseable dates should be null");
}

/// A numeric column silently full of zeros is far worse in an analytic query
/// than one with visible nulls.
#[test]
fn unparseable_numbers_become_null_not_zero() {
    let columns = vec![col("COUNT", "I"), col("AMOUNT", "P")];
    let rows = vec![row(&["not a number", "also not"]), row(&["", ""])];
    let batch = rows_to_record_batch(&rows, &columns).expect("batch");

    let counts = batch.column(0).as_any().downcast_ref::<Int64Array>().unwrap();
    let amounts = batch.column(1).as_any().downcast_ref::<Float64Array>().unwrap();
    for i in 0..2 {
        assert!(counts.is_null(i), "row {i} count should be null");
        assert!(amounts.is_null(i), "row {i} amount should be null");
    }
}

/// A row shorter than the schema must not shift values into the wrong columns.
#[test]
fn a_short_row_yields_nulls_not_shifted_values() {
    let columns = vec![col("A", "C"), col("B", "C"), col("C", "I")];
    let rows = vec![row(&["only-one"])];
    let batch = rows_to_record_batch(&rows, &columns).expect("batch");

    let a = batch.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    let b = batch.column(1).as_any().downcast_ref::<StringArray>().unwrap();
    let c = batch.column(2).as_any().downcast_ref::<Int64Array>().unwrap();
    assert_eq!(a.value(0), "only-one");
    assert!(b.is_null(0));
    assert!(c.is_null(0));
}

#[test]
fn handles_an_empty_result() {
    let batch = rows_to_record_batch(&[], &[col("A", "C")]).expect("batch");
    assert_eq!(batch.num_rows(), 0);
    assert_eq!(batch.num_columns(), 1);
}

#[test]
fn trims_the_fixed_width_padding_from_text() {
    let columns = vec![col("NAME", "C")];
    let rows = vec![row(&["padded          "])];
    let batch = rows_to_record_batch(&rows, &columns).expect("batch");
    let names = batch.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(names.value(0), "padded");
}

// -- the direct raw-row path ------------------------------------------------

use erpl_proto_arrow::raw_rows_to_record_batch;

/// Encodes text as the fixed-width UTF-16LE a table read delivers.
fn raw(text: &str, width_chars: usize) -> Vec<u8> {
    let padded = format!("{text:<width_chars$}");
    padded
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect()
}

/// The direct path must produce exactly what the row path produces.
#[test]
fn raw_path_matches_the_row_path() {
    let columns = vec![col("NAME", "C"), col("COUNT", "I"), col("AMOUNT", "CURR")];
    let inputs = [
        "alpha|3|12.50",
        "beta|-7|0.01",
        "gamma|0|99.99-",
        "delta||",
    ];

    let raw_rows: Vec<Vec<u8>> = inputs.iter().map(|t| raw(t, 40)).collect();
    let rows: Vec<Row> = inputs
        .iter()
        .map(|t| Row::from_fields(&t.split('|').collect::<Vec<_>>(), '|'))
        .collect();

    let from_raw = raw_rows_to_record_batch(&raw_rows, &columns, '|').expect("raw batch");
    let from_rows = rows_to_record_batch(&rows, &columns).expect("row batch");

    assert_eq!(from_raw.num_rows(), from_rows.num_rows());
    assert_eq!(from_raw.num_columns(), from_rows.num_columns());
    for c in 0..from_raw.num_columns() {
        assert_eq!(
            from_raw.column(c).as_ref(),
            from_rows.column(c).as_ref(),
            "column {c} differs between the raw and row paths"
        );
    }
}

/// A row with fewer fields than the schema must leave the rest null, not shift
/// later values into the wrong columns.
#[test]
fn raw_path_pads_short_rows_with_nulls() {
    let columns = vec![col("A", "C"), col("B", "C"), col("C", "I")];
    let rows = vec![raw("only-one", 20)];
    let batch = raw_rows_to_record_batch(&rows, &columns, '|').expect("batch");

    let a = batch.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    let b = batch.column(1).as_any().downcast_ref::<StringArray>().unwrap();
    let c = batch.column(2).as_any().downcast_ref::<Int64Array>().unwrap();
    assert_eq!(a.value(0), "only-one");
    assert!(b.is_null(0));
    assert!(c.is_null(0));
}

/// Extra fields beyond the schema are ignored rather than overflowing.
#[test]
fn raw_path_ignores_extra_fields() {
    let columns = vec![col("A", "C")];
    let rows = vec![raw("first|second|third", 30)];
    let batch = raw_rows_to_record_batch(&rows, &columns, '|').expect("batch");
    assert_eq!(batch.num_columns(), 1);
    let a = batch.column(0).as_any().downcast_ref::<StringArray>().unwrap();
    assert_eq!(a.value(0), "first");
}

/// A read that selects a subset of columns must build its schema from that
/// subset, in that order. Using the whole catalogue pairs each value with the
/// wrong column: selecting one field fills the table's *first* column with it.
#[test]
fn selecting_columns_narrows_and_orders_the_schema() {
    let catalogue = vec![
        erpl_proto_arrow::ColumnSpec { name: "TABNAME".into(), abap_type: "CHAR".into(), length: 30, decimals: 0 },
        erpl_proto_arrow::ColumnSpec { name: "FIELDNAME".into(), abap_type: "CHAR".into(), length: 30, decimals: 0 },
        erpl_proto_arrow::ColumnSpec { name: "POSITION".into(), abap_type: "NUMC".into(), length: 4, decimals: 0 },
    ];

    let picked = erpl_proto_arrow::select_columns(&catalogue, &["POSITION".into(), "TABNAME".into()])
        .expect("select");
    let names: Vec<&str> = picked.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, ["POSITION", "TABNAME"], "order follows the request");

    // No selection means the whole catalogue, unchanged.
    assert_eq!(erpl_proto_arrow::select_columns(&catalogue, &[]).unwrap().len(), 3);

    // A field the dictionary does not describe would shift every later value
    // into the wrong column, so it is refused.
    assert!(erpl_proto_arrow::select_columns(&catalogue, &["NOPE".into()]).is_err());
}
