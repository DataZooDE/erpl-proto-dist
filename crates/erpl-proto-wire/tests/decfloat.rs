//! `DECFLOAT16` and `DECFLOAT34`.
//!
//! The two anchor cases are values an SAP system produced: A4H was asked to
//! show the bytes behind `decfloat16 '1.25'` and `decfloat34 '-12345.6789'`,
//! and the first of them was then seen arriving over the wire unchanged
//! (`crates/erpl_proto/examples/probe_decfloat_wire.rs`). Everything else here is
//! the format's own arithmetic, which is worth checking exhaustively because
//! one wrong declet is a wrong digit in a number that still looks plausible.

use erpl_proto_wire::decfloat::{
    decode_decimal128, decode_decimal64, encode_decimal128, encode_decimal64,
};

/// `decfloat16 '1.25'`, as A4H stores and sends it.
const ABAP_1_25: [u8; 8] = [0xa5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x22];

/// `decfloat34 '-12345.6789'`, as A4H stores it.
const ABAP_NEG: [u8; 16] = [
    0xcf, 0x5b, 0x39, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xa2,
];

#[test]
fn decodes_what_abap_sent() {
    assert_eq!(decode_decimal64(&ABAP_1_25).expect("decode"), "1.25");
    assert_eq!(decode_decimal128(&ABAP_NEG).expect("decode"), "-12345.6789");
}

#[test]
fn encodes_what_abap_expects() {
    assert_eq!(encode_decimal64("1.25").expect("encode"), ABAP_1_25);
    assert_eq!(encode_decimal128("-12345.6789").expect("encode"), ABAP_NEG);
}

/// Decimal floating point keeps the precision it was written with: `1.20` and
/// `1.2` are the same number in different representations, and normalising one
/// into the other would change what the receiving system stores. This is the
/// property that makes the type worth having for money.
#[test]
fn trailing_zeros_are_preserved() {
    assert_eq!(decode_decimal64(&encode_decimal64("1.20").unwrap()).unwrap(), "1.20");
    assert_eq!(decode_decimal64(&encode_decimal64("1.2").unwrap()).unwrap(), "1.2");
    assert_ne!(
        encode_decimal64("1.20").unwrap(),
        encode_decimal64("1.2").unwrap(),
        "the two must not collapse to one encoding"
    );
}

/// Values that binary floating point cannot hold exactly. Round-tripping them
/// through `f64` is the mistake this type exists to avoid, and it would pass a
/// test that only compared to six decimal places.
#[test]
fn values_binary_floats_cannot_hold() {
    for text in ["0.1", "0.2", "0.3", "1.005", "2.675", "0.000001", "-0.1"] {
        let round = decode_decimal64(&encode_decimal64(text).unwrap()).unwrap();
        assert_eq!(round, text, "{text} did not survive");
    }
}

#[test]
fn round_trips_across_the_range() {
    let cases = [
        "0",
        "1",
        "-1",
        "9999999999999999",         // sixteen digits, the DECFLOAT16 limit
        "-9999999999999999",
        "1E+100",
        "1E-100",
        "123456.789",
        "-0.0000000000000001",
    ];
    for text in cases {
        let bytes = encode_decimal64(text).unwrap_or_else(|e| panic!("{text}: {e}"));
        assert_eq!(bytes.len(), 8);
        let back = decode_decimal64(&bytes).expect("decode");
        // Re-encoding must reach the same bytes, which is the property that
        // matters on the wire even where the text is written differently.
        assert_eq!(
            encode_decimal64(&back).expect("re-encode"),
            bytes,
            "{text} rendered as {back}, which encodes differently"
        );
    }
}

#[test]
fn thirty_four_digits_fit_decfloat34() {
    let text = "1234567890123456789012345678901234";
    assert_eq!(text.len(), 34);
    let bytes = encode_decimal128(text).expect("encode");
    assert_eq!(bytes.len(), 16);
    assert_eq!(decode_decimal128(&bytes).expect("decode"), text);

    // One digit more does not fit, and must be refused rather than rounded:
    // silently dropping a digit from an amount is the worst possible failure
    // for the type SAP uses for money.
    assert!(encode_decimal128(&format!("{text}5")).is_err());
}

/// Every declet must survive a round trip. There are only a thousand digit
/// triples, so there is no reason to sample: a single wrong entry is a single
/// wrong digit, in a number that still looks like a number.
#[test]
fn every_declet_round_trips() {
    for value in 0..1000u32 {
        let text = format!("{value}");
        let bytes = encode_decimal64(&text).expect("encode");
        assert_eq!(decode_decimal64(&bytes).expect("decode"), text, "{value}");
    }
}

/// The three digits of a declet are packed together, so a fault can hide in a
/// combination rather than in a single digit. This walks all thousand.
#[test]
fn every_digit_triple_round_trips() {
    for a in 0..10u32 {
        for b in 0..10u32 {
            for c in 0..10u32 {
                // Placed in the middle of a longer coefficient, so the triple
                // is genuinely inside a declet rather than at an edge.
                let text = format!("1{a}{b}{c}1");
                let bytes = encode_decimal64(&text).expect("encode");
                assert_eq!(decode_decimal64(&bytes).expect("decode"), text);
            }
        }
    }
}

#[test]
fn infinities_and_nan_survive() {
    for text in ["Infinity", "-Infinity", "NaN", "-NaN"] {
        assert_eq!(
            decode_decimal64(&encode_decimal64(text).unwrap()).unwrap(),
            text
        );
    }
}

#[test]
fn rejects_what_is_not_a_number() {
    assert!(encode_decimal64("").is_err());
    assert!(encode_decimal64("twelve").is_err());
    assert!(encode_decimal64("1.2.3").is_err());
    assert!(decode_decimal64(&[0; 4]).is_err(), "a short value is not a decfloat");
    assert!(decode_decimal128(&[0; 8]).is_err());
}

/// Through the ordinary value layer, which is how a call actually carries one.
/// The declared width matters here: the interface says 16 and 34 for these
/// types, but those are digits — putting 16 bytes on the wire for a DECFLOAT16
/// would shift every field after it.
#[test]
fn goes_through_the_value_layer() {
    use erpl_proto_wire::types::{decode_value, encode_value, RfcType, RfcValue};

    let encoded = encode_value(
        &RfcValue::Text("1.25".into()),
        RfcType::DecFloat16,
        16, // the declared length, which is digits and not bytes
    )
    .expect("encode");
    assert_eq!(encoded.len(), 8, "a DECFLOAT16 is eight bytes on the wire");
    assert_eq!(encoded, ABAP_1_25);

    assert_eq!(
        decode_value(&encoded, RfcType::DecFloat16).expect("decode"),
        RfcValue::Text("1.25".into())
    );

    let wide = encode_value(
        &RfcValue::Text("-12345.6789".into()),
        RfcType::DecFloat34,
        34,
    )
    .expect("encode");
    assert_eq!(wide.len(), 16);
    assert_eq!(wide, ABAP_NEG);

    // A binary float is refused rather than converted: 0.1 has no exact f64,
    // so accepting one would put a different number on the wire.
    assert!(encode_value(&RfcValue::Float(0.1), RfcType::DecFloat16, 16).is_err());
}

/// An exponent the format cannot hold must be refused, not wrapped.
///
/// The top two bits of the exponent share the combination field with the
/// leading digit, and `11` there means something else entirely. Letting an
/// exponent reach it does not overflow or panic: it writes a different number.
/// `1E+400` used to encode to bytes that read back as `8.000000000000001E-353`.
#[test]
fn refuses_an_exponent_the_format_cannot_hold() {
    // decimal64 holds a biased exponent of 0..=767, i.e. 10^-398 to 10^369
    // for a single-digit coefficient.
    assert!(encode_decimal64("1E+369").is_ok(), "the largest exponent should fit");
    assert!(encode_decimal64("1E+370").is_err(), "one past it must be refused");
    assert!(encode_decimal64("1E+400").is_err());
    assert!(encode_decimal64("1E-398").is_ok());
    assert!(encode_decimal64("1E-400").is_err());

    // decimal128 reaches much further.
    assert!(encode_decimal128("1E+6111").is_ok());
    assert!(encode_decimal128("1E+6112").is_err());
    assert!(encode_decimal128("1E-6176").is_ok());
    assert!(encode_decimal128("1E-6177").is_err());
}

/// An exponent large enough to overflow the arithmetic that checks it must be
/// refused, not panic. Both bounds come from the caller.
#[test]
fn refuses_an_exponent_that_overflows_the_check() {
    assert!(encode_decimal64("1e2147483647").is_err());
    assert!(encode_decimal64("1.0e-2147483648").is_err());
    assert!(encode_decimal128("1e2147483647").is_err());
}

/// The combination field `11110` is infinity and `11111` is NaN, so an
/// exponent allowed to reach that far does not overflow — it encodes a number
/// as one of those. This is the boundary either side of the fix.
#[test]
fn an_out_of_range_exponent_does_not_become_infinity() {
    for text in ["6E+370", "7E+370", "9E+400"] {
        assert!(
            encode_decimal64(text).is_err(),
            "{text} must be refused rather than encoded as Infinity or NaN"
        );
    }
}
