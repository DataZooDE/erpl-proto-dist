//! Building a whole request document from typed values.
//!
//! The assertion is byte-equality against the reference's own payload. That is
//! available because the encoding has no free choices — the string table is
//! filled in first-use order and nothing else varies (spec BXML-4) — so
//! anything less than byte-equality would be hiding a difference.

// 3.14159 is the value in the reference's captured payload, not an approximation of PI.
#![allow(clippy::approx_constant)]

use erpl_proto_wire::asxml::{to_document, Node, Param, TypedLeaf};
use erpl_proto_wire::basxml::render;
use erpl_proto_wire::types::{RfcType, RfcValue};

fn leaf(value: RfcValue, ty: RfcType, length_bytes: u32) -> Node {
    Node::Leaf(TypedLeaf { value, ty, decimals: 0, length_bytes })
}

fn text(value: &str, ty: RfcType, length_bytes: u32) -> Node {
    leaf(RfcValue::Text(value.into()), ty, length_bytes)
}

/// `RFCTEST` in DDIC component order, which is the order asXML reads it in.
fn rfctest(
    float: f64,
    char1: &str,
    int2: i64,
    int1: i64,
    char4: &str,
    int4: i64,
    hex3: Vec<u8>,
    char2: &str,
    time: &str,
    date: &str,
    data1: &str,
    data2: &str,
) -> Node {
    Node::Structure(vec![
        ("RFCFLOAT".into(), leaf(RfcValue::Float(float), RfcType::Float, 8)),
        ("RFCCHAR1".into(), text(char1, RfcType::Char, 2)),
        ("RFCINT2".into(), leaf(RfcValue::Int(int2), RfcType::Int2, 2)),
        ("RFCINT1".into(), leaf(RfcValue::Int(int1), RfcType::Int1, 1)),
        ("RFCCHAR4".into(), text(char4, RfcType::Char, 8)),
        ("RFCINT4".into(), leaf(RfcValue::Int(int4), RfcType::Int4, 4)),
        ("RFCHEX3".into(), leaf(RfcValue::Bytes(hex3), RfcType::Byte, 3)),
        ("RFCCHAR2".into(), text(char2, RfcType::Char, 4)),
        ("RFCTIME".into(), text(time, RfcType::Time, 6)),
        ("RFCDATE".into(), text(date, RfcType::Date, 8)),
        ("RFCDATA1".into(), text(data1, RfcType::Char, 100)),
        ("RFCDATA2".into(), text(data2, RfcType::Char, 100)),
    ])
}

#[test]
fn an_stfc_structure_call_is_rebuilt_byte_for_byte() {
    // The values are the oracle's, at `oracle/bxmlgen.c:88-108`.
    let params = vec![
        Param {
            name: "IMPORTSTRUCT".into(),
            node: rfctest(
                3.14159, "Z", -7, 200, "WXYZ", 123456789,
                vec![0xde, 0xad, 0xbf], "QQ", "123456", "20260813",
                "hello data one", "",
            ),
        },
        Param {
            name: "RFCTABLE".into(),
            node: Node::Table(
                (0..3)
                    .map(|r| {
                        rfctest(
                            0.0, "", 0, 0, &format!("R{r:03}"), 1000 + r,
                            Vec::new(), "", "", "", "", "",
                        )
                    })
                    .collect(),
            ),
        },
    ];

    let ours = render(&to_document(&params).expect("document builds"));
    let reference = include_bytes!("fixtures/basxml/stfc_struct_call.bxml");
    assert_eq!(
        ours.len(),
        reference.len(),
        "length differs: ours {} vs reference {}",
        ours.len(),
        reference.len()
    );
    assert_eq!(ours, reference, "our document differs from the reference's bytes");
}

#[test]
fn every_scalar_type_rebuilds_the_reference_document() {
    // `Z_ERPL_BASXML`, whose values are at `oracle/bxmlgen.c` in the `types`
    // mode. Parameter order is the order the reference emitted them, which is
    // alphabetical rather than interface order.
    let params = vec![
        Param { name: "IV_CHAR".into(), node: text("basxml chars", RfcType::Char, 60) },
        Param { name: "IV_CURR".into(), node: text("-98765.43", RfcType::Bcd, 12) },
        Param { name: "IV_DATE".into(), node: text("20260830", RfcType::Date, 8) },
        Param { name: "IV_DECF16".into(), node: text("1.20", RfcType::DecFloat16, 8) },
        Param {
            name: "IV_DECF34".into(),
            node: text("-12345.678901234567890123456789", RfcType::DecFloat34, 16),
        },
        Param { name: "IV_FLOAT".into(), node: leaf(RfcValue::Float(-2.5e-3), RfcType::Float, 8) },
        Param { name: "IV_INT1".into(), node: leaf(RfcValue::Int(200), RfcType::Int1, 1) },
        Param { name: "IV_INT2".into(), node: leaf(RfcValue::Int(-12345), RfcType::Int2, 2) },
        Param { name: "IV_INT4".into(), node: leaf(RfcValue::Int(-2000000000), RfcType::Int4, 4) },
        Param {
            name: "IV_INT8".into(),
            node: leaf(RfcValue::Int(-9223372036854775807), RfcType::Int8, 8),
        },
        Param { name: "IV_NUMC".into(), node: text("0123456789", RfcType::Numc, 20) },
        Param { name: "IV_QUAN".into(), node: text("-12345.678", RfcType::Bcd, 8) },
        Param {
            name: "IV_RAW".into(),
            node: leaf(RfcValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef]), RfcType::XString, 0),
        },
        Param { name: "IV_STR".into(), node: text("a string value", RfcType::String, 0) },
        Param { name: "IV_TIME".into(), node: text("235959", RfcType::Time, 6) },
        Param {
            name: "IV_UTC".into(),
            node: text("2026-08-30 23:59:58.1234567", RfcType::Utclong, 8),
        },
        Param { name: "IT_ROWS".into(), node: Node::Table(Vec::new()) },
    ];

    let ours = render(&to_document(&params).expect("document builds"));
    let reference = include_bytes!("fixtures/basxml/z_erpl_basxml_call.bxml");
    assert_eq!(ours, reference, "our document differs from the reference's bytes");
}
