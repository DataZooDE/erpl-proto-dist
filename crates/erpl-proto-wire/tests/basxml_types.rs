//! The scalars no stock interface carries (spec BXML-12), and the ways a reply
//! differs from a request (spec BXML-13).
//!
//! Ground truth is a single round trip of `Z_ERPL_BASXML` — `Z_ERPL_DATATYPES`
//! with `TFDIR-FMODE = 'X'`, so the same interface, flagged for basXML. The
//! values the oracle sent are recorded in `oracle/bxmlgen.c`, and the control
//! capture `bxml-types-control` is the same program calling the *unflagged*
//! twin, which produces a classic call.

use erpl_proto_wire::asxml::{parse_leaf, render_leaf, TypedLeaf};
use erpl_proto_wire::basxml::{parse, Content};
use erpl_proto_wire::types::{RfcType, RfcValue};

const CALL: &[u8] = include_bytes!("fixtures/basxml/z_erpl_basxml_call.bxml");
const REPLY: &[u8] = include_bytes!("fixtures/basxml/z_erpl_basxml_reply.bxml");
const INITIAL: &[u8] = include_bytes!("fixtures/basxml/z_erpl_basxml_initial.bxml");

fn leaf(value: RfcValue, ty: RfcType, length_bytes: u32) -> TypedLeaf {
    TypedLeaf { value, ty, decimals: 0, length_bytes }
}

fn content_of(document: &[u8], name: &str) -> Content {
    parse(document)
        .expect("fixture parses")
        .params
        .iter()
        .find(|p| p.name == name)
        .unwrap_or_else(|| panic!("{name} in the document"))
        .content
        .clone()
}

fn text_of(document: &[u8], name: &str) -> String {
    match content_of(document, name) {
        Content::Text(t) => t,
        other => panic!("{name} is {other:?}, not text"),
    }
}

#[test]
fn packed_decimals_are_plain_signed_text_at_their_declared_scale() {
    assert_eq!(text_of(CALL, "IV_QUAN"), "-12345.678");
    assert_eq!(text_of(CALL, "IV_CURR"), "-98765.43");
    for (value, expected) in [("-12345.678", "-12345.678"), ("-98765.43", "-98765.43")] {
        assert_eq!(
            render_leaf(&leaf(RfcValue::Text(value.into()), RfcType::Bcd, 8)).unwrap(),
            Content::Text(expected.into())
        );
    }
}

#[test]
fn a_decfloat16_keeps_its_trailing_zero() {
    // `1.20` is not `1.2` in decimal arithmetic; the trailing zero is part of
    // the value and survives the round trip, so a renderer must not normalise.
    assert_eq!(text_of(CALL, "IV_DECF16"), "1.20");
    assert_eq!(text_of(REPLY, "EV_DECF16"), "1.20");
    assert_eq!(
        render_leaf(&leaf(RfcValue::Text("1.20".into()), RfcType::DecFloat16, 8)).unwrap(),
        Content::Text("1.20".into())
    );
}

#[test]
fn a_decfloat34_carries_its_full_precision() {
    assert_eq!(text_of(CALL, "IV_DECF34"), "-12345.678901234567890123456789");
    assert_eq!(
        render_leaf(&leaf(
            RfcValue::Text("-12345.678901234567890123456789".into()),
            RfcType::DecFloat34,
            16
        ))
        .unwrap(),
        Content::Text("-12345.678901234567890123456789".into())
    );
}

#[test]
fn int8_survives_at_its_limit() {
    assert_eq!(text_of(CALL, "IV_INT8"), "-9223372036854775807");
    assert_eq!(
        render_leaf(&leaf(RfcValue::Int(-9223372036854775807), RfcType::Int8, 8)).unwrap(),
        Content::Text("-9223372036854775807".into())
    );
    assert_eq!(
        parse_leaf(&Content::Text("-9223372036854775807".into()), RfcType::Int8, 8).unwrap(),
        RfcValue::Int(-9223372036854775807)
    );
}

#[test]
fn a_utclong_is_iso_8601_here_and_abap_form_everywhere_else() {
    // The rest of the library renders `YYYY-MM-DD HH:MM:SS.fffffff` (spec
    // VAL-8). basXML wants a `T` and a `Z`, so the two are bridged rather than
    // letting a second time format leak into the value layer.
    assert_eq!(text_of(CALL, "IV_UTC"), "2026-08-30T23:59:58.1234567Z");
    let abap = "2026-08-30 23:59:58.1234567";
    assert_eq!(
        render_leaf(&leaf(RfcValue::Text(abap.into()), RfcType::Utclong, 8)).unwrap(),
        Content::Text("2026-08-30T23:59:58.1234567Z".into())
    );
    assert_eq!(
        parse_leaf(&content_of(CALL, "IV_UTC"), RfcType::Utclong, 8).unwrap(),
        RfcValue::Text(abap.into())
    );
}

#[test]
fn numc_keeps_its_leading_zeros() {
    assert_eq!(text_of(CALL, "IV_NUMC"), "0123456789");
    assert_eq!(
        parse_leaf(&Content::Text("0123456789".into()), RfcType::Numc, 20).unwrap(),
        RfcValue::Text("0123456789".into())
    );
}

#[test]
fn a_request_carries_only_the_parameters_the_caller_set() {
    // Invoking the same module with nothing set produces a document with the
    // table parameter and nothing else. There is no "initial" rendering at the
    // top level, only absence -- which an encoder must reproduce, or it sends
    // sixteen initial values ABAP never asked for.
    let names: Vec<String> = parse(INITIAL).unwrap().params.iter().map(|p| p.name.clone()).collect();
    assert_eq!(names, vec!["IT_ROWS".to_string()], "got {names:?}");
}

// -- BXML-13: the reply is written by a different writer -------------------

#[test]
fn a_reply_names_table_rows_after_the_line_type_not_item() {
    // The difference that loses data silently: a reader looking for `item`
    // finds no rows in a reply and reports an empty table rather than failing.
    let Content::Elements(rows) = content_of(REPLY, "IT_ROWS") else {
        panic!("IT_ROWS is a table");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "RFCTEST", "a reply names the row after its line type");

    let Content::Elements(request_rows) =
        content_of(include_bytes!("fixtures/basxml/stfc_struct_call.bxml"), "RFCTABLE")
    else {
        panic!("RFCTABLE is a table");
    };
    assert_eq!(request_rows[0].name, "item", "a request names it `item`");
}

#[test]
fn a_reply_writes_floats_in_exponent_form() {
    // Same value, same call: plain 32-significant-digit decimal on the way out,
    // shortest-round-trip exponent form on the way back.
    assert_eq!(text_of(CALL, "IV_FLOAT"), "-0.0025000000000000000520417042793042");
    assert_eq!(text_of(REPLY, "EV_FLOAT"), "-2.5000000000000001E-3");
    // Both must decode to the value that was sent.
    for form in ["-0.0025000000000000000520417042793042", "-2.5000000000000001E-3"] {
        assert_eq!(
            parse_leaf(&Content::Text(form.into()), RfcType::Float, 8).unwrap(),
            RfcValue::Float(-2.5e-3),
            "{form} should decode to -2.5e-3"
        );
    }
}

#[test]
fn an_initial_raw_is_empty_in_a_reply_but_full_width_in_a_request() {
    let Content::Elements(rows) = content_of(REPLY, "IT_ROWS") else { panic!() };
    let Content::Elements(members) = &rows[0].content else { panic!() };
    let hex3 = members.iter().find(|m| m.name == "RFCHEX3").expect("RFCHEX3");
    assert_eq!(hex3.content, Content::Empty, "a reply leaves an initial RAW empty");

    // The request side sends the same field as its full declared width of
    // zeros, which is what BXML-7 records and what our renderer produces.
    assert_eq!(
        render_leaf(&leaf(RfcValue::Bytes(Vec::new()), RfcType::Byte, 3)).unwrap(),
        Content::Bytes(vec![0, 0, 0])
    );
    // Decoding the empty reply form must restore the width, so a caller sees
    // the same bytes either way.
    assert_eq!(
        parse_leaf(&Content::Empty, RfcType::Byte, 3).unwrap(),
        RfcValue::Bytes(vec![0, 0, 0])
    );
}

#[test]
fn every_scalar_round_trips_through_render_and_parse() {
    // The properties that matter to a caller: what goes in comes out.
    let cases = [
        (RfcValue::Text("-12345.678".into()), RfcType::Bcd, 8u32),
        (RfcValue::Text("1.20".into()), RfcType::DecFloat16, 8),
        (RfcValue::Text("-12345.678901234567890123456789".into()), RfcType::DecFloat34, 16),
        (RfcValue::Int(-9223372036854775807), RfcType::Int8, 8),
        (RfcValue::Text("2026-08-30 23:59:58.1234567".into()), RfcType::Utclong, 8),
        (RfcValue::Text("20260830".into()), RfcType::Date, 8),
        (RfcValue::Text("235959".into()), RfcType::Time, 6),
        (RfcValue::Float(-2.5e-3), RfcType::Float, 8),
        (RfcValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]), RfcType::XString, 0),
    ];
    for (value, ty, length) in cases {
        let rendered = render_leaf(&leaf(value.clone(), ty, length))
            .unwrap_or_else(|e| panic!("render {ty:?}: {e}"));
        let back = parse_leaf(&rendered, ty, length).unwrap_or_else(|e| panic!("parse {ty:?}: {e}"));
        assert_eq!(back, value, "{ty:?} did not survive the round trip");
    }
}
