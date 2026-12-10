//! Value encoding tests (spec 06-values.md).

use erpl_proto_wire::types::{
    decode_packed_decimal, decode_value, encode_value, from_utf16le, utf16le, RfcType, RfcValue,
    ValueError,
};

/// Decoding helper for the many tests that expect success.
fn decode(bytes: &[u8], ty: RfcType) -> RfcValue {
    decode_value(bytes, ty).expect("decode")
}

/// Spec VAL-1: fixed-width text is blank-padded to the declared width.
#[test]
fn pads_fixed_width_text_to_the_declared_width() {
    // CHAR 5 => 10 declared bytes.
    let encoded = encode_value(&RfcValue::Text("ab".into()), RfcType::Char, 10).expect("encode");
    assert_eq!(encoded, utf16le("ab   "));
    assert_eq!(encoded.len(), 10);
}

#[test]
fn does_not_truncate_a_value_wider_than_declared() {
    // Truncating would silently corrupt data; the server should reject it
    // instead so the caller learns.
    let encoded = encode_value(&RfcValue::Text("abcdef".into()), RfcType::Char, 4).expect("encode");
    assert_eq!(encoded, utf16le("abcdef"));
}

/// Spec VAL-3: STRING carries its own length and is never padded. Spec VAL-5:
/// it is UTF-8, unlike every fixed-width text type.
#[test]
fn never_pads_a_string() {
    let encoded = encode_value(&RfcValue::Text("hi".into()), RfcType::String, 0).expect("encode");
    assert_eq!(encoded, b"hi");
}

/// Spec VAL-2: integers are binary little-endian, of the declared width.
#[test]
fn encodes_integers_little_endian() {
    assert_eq!(
        encode_value(&RfcValue::Int(7), RfcType::Int4, 4).expect("encode"),
        vec![0x07, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        encode_value(&RfcValue::Int(-1), RfcType::Int2, 2).expect("encode"),
        vec![0xff, 0xff]
    );
    assert_eq!(
        encode_value(&RfcValue::Int(1), RfcType::Int8, 8).expect("encode"),
        vec![1, 0, 0, 0, 0, 0, 0, 0]
    );
    assert_eq!(
        encode_value(&RfcValue::Int(255), RfcType::Int1, 1).expect("encode"),
        vec![0xff]
    );
}

#[test]
fn round_trips_integers() {
    for (ty, width) in [
        (RfcType::Int1, 1u32),
        (RfcType::Int2, 2),
        (RfcType::Int4, 4),
        (RfcType::Int8, 8),
    ] {
        for value in [0i64, 1, 42, 127] {
            let bytes = encode_value(&RfcValue::Int(value), ty, width).expect("encode");
            assert_eq!(bytes.len(), width as usize);
            assert_eq!(decode(&bytes, ty), RfcValue::Int(value), "{ty} {value}");
        }
    }
    // Negative values, for the signed widths.
    for (ty, width) in [(RfcType::Int2, 2u32), (RfcType::Int4, 4), (RfcType::Int8, 8)] {
        let bytes = encode_value(&RfcValue::Int(-12345), ty, width).expect("encode");
        assert_eq!(decode(&bytes, ty), RfcValue::Int(-12345), "{ty}");
    }
}

/// An out-of-range integer must be refused, not silently wrapped into a
/// different number.
#[test]
fn refuses_an_integer_that_does_not_fit() {
    assert_eq!(
        encode_value(&RfcValue::Int(70000), RfcType::Int2, 2),
        Err(ValueError::OutOfRange {
            value: 70000,
            ty: RfcType::Int2
        })
    );
    assert!(encode_value(&RfcValue::Int(-1), RfcType::Int1, 1).is_err());
    assert!(encode_value(&RfcValue::Int(i64::MAX), RfcType::Int4, 4).is_err());
}

#[test]
fn round_trips_floats() {
    let bytes = encode_value(&RfcValue::Float(1.5), RfcType::Float, 8).expect("encode");
    assert_eq!(bytes.len(), 8);
    assert_eq!(decode(&bytes, RfcType::Float), RfcValue::Float(1.5));
}

#[test]
fn zero_pads_fixed_width_binary_but_not_xstring() {
    let raw = encode_value(&RfcValue::Bytes(vec![1, 2]), RfcType::Byte, 4).expect("encode");
    assert_eq!(raw, vec![1, 2, 0, 0]);

    let xs = encode_value(&RfcValue::Bytes(vec![1, 2]), RfcType::XString, 0).expect("encode");
    assert_eq!(xs, vec![1, 2]);
}

/// Spec VAL-3: the NUL terminator on a returned STRING is framing, and must be
/// stripped for STRING only — a CHAR field may legitimately contain NULs.
#[test]
fn strips_the_string_terminator_but_not_from_char() {
    // A STRING is UTF-8 (spec VAL-5) and a CHAR is UTF-16LE, so the two
    // terminators are not the same bytes.
    assert_eq!(
        decode(b"hello\0", RfcType::String),
        RfcValue::Text("hello".into())
    );
    assert_eq!(
        decode(&utf16le("hello\0"), RfcType::Char),
        RfcValue::Text("hello\0".into())
    );
}

#[test]
fn rejects_a_value_whose_rust_type_does_not_suit_the_parameter() {
    assert!(encode_value(&RfcValue::Bytes(vec![1]), RfcType::Char, 2).is_err());
    assert!(encode_value(&RfcValue::Text("abc".into()), RfcType::Int4, 4).is_err());
    // A structure or table is sent as a byte image (spec STR-3), so text is a
    // type mismatch rather than an unsupported type.
    assert!(matches!(
        encode_value(&RfcValue::Text("x".into()), RfcType::Table, 0),
        Err(ValueError::TypeMismatch { .. })
    ));
    // A byte image is accepted and padded to the declared width.
    assert_eq!(
        encode_value(&RfcValue::Bytes(vec![1, 2]), RfcType::Structure, 4).expect("encode"),
        vec![1, 2, 0, 0]
    );
    // Still refused when it exceeds the declared width.
    assert!(matches!(
        encode_value(&RfcValue::Bytes(vec![1, 2, 3]), RfcType::Structure, 2),
        Err(ValueError::TooLong { .. })
    ));
}

/// Numeric text supplied for an integer parameter is a convenience worth
/// keeping, since callers often have strings.
#[test]
fn accepts_numeric_text_for_an_integer_parameter() {
    assert_eq!(
        encode_value(&RfcValue::Text(" 42 ".into()), RfcType::Int4, 4).expect("encode"),
        vec![42, 0, 0, 0]
    );
}

#[test]
fn utf16_round_trips_including_non_ascii() {
    for text in ["", "abc", "Grüße", "日本語"] {
        assert_eq!(from_utf16le(&utf16le(text)), text);
    }
}

/// A short buffer must be an error, never a fabricated number. Zero is the
/// most dangerous possible wrong answer for an integer.
#[test]
fn does_not_invent_an_integer_from_a_short_buffer() {
    for (ty, bytes) in [
        (RfcType::Int1, &[][..]),
        (RfcType::Int2, &[1][..]),
        (RfcType::Int4, &[1, 2][..]),
        (RfcType::Int8, &[1, 2, 3, 4][..]),
        (RfcType::Float, &[1, 2, 3][..]),
    ] {
        assert!(
            decode_value(bytes, ty).is_err(),
            "{ty} with {} bytes should not decode",
            bytes.len()
        );
    }
}

/// A type whose encoding is not established must be reported, not rendered as
/// text: bytes read as UTF-16 produce something that looks like data.
#[test]
fn refuses_to_guess_at_an_unimplemented_type() {
    assert!(
        matches!(
            decode_value(&[0x12, 0x34], RfcType::Unknown('Z')),
            Err(ValueError::Undecodable { .. })
        ),
        "an unknown type should be reported as undecodable"
    );

    // The decimal floats used to be in that list and are now implemented
    // (spec DEC-1). They still refuse a value of the wrong width rather than
    // decoding whatever is there.
    for ty in [RfcType::DecFloat16, RfcType::DecFloat34] {
        assert!(
            decode_value(&[0x12, 0x34], ty).is_err(),
            "{ty} should refuse two bytes"
        );
    }
}

/// Fixed-width binary must never be truncated to fit.
#[test]
fn refuses_binary_longer_than_the_declared_width() {
    assert_eq!(
        encode_value(&RfcValue::Bytes(vec![1, 2, 3, 4, 5]), RfcType::Byte, 4),
        Err(ValueError::TooLong {
            len: 5,
            width: 4,
            ty: RfcType::Byte
        })
    );
}

/// ABAP packed decimal: two digits per byte with the sign in the final nibble.
#[test]
fn decodes_packed_decimal() {
    // 12345 positive: nibbles 1 2 3 4 5 then sign C.
    assert_eq!(decode_packed_decimal(&[0x12, 0x34, 0x5c], 0).unwrap(), "12345");
    // Negative sign nibble D.
    assert_eq!(decode_packed_decimal(&[0x12, 0x34, 0x5d], 0).unwrap(), "-12345");
    // With two decimals.
    assert_eq!(decode_packed_decimal(&[0x12, 0x34, 0x5c], 2).unwrap(), "123.45");
    // Leading zeros are not significant.
    assert_eq!(decode_packed_decimal(&[0x00, 0x00, 0x1c], 0).unwrap(), "1");
    // A value smaller than its decimal places keeps a leading zero.
    assert_eq!(decode_packed_decimal(&[0x00, 0x00, 0x5c], 3).unwrap(), "0.005");
}

#[test]
fn rejects_a_packed_decimal_with_a_non_digit_nibble() {
    // 0xA is not a digit and is not in the sign position.
    assert!(decode_packed_decimal(&[0xa1, 0x2c], 0).is_err());
    assert!(decode_packed_decimal(&[], 0).is_err());
}

/// An odd trailing byte cannot be part of a UTF-16 unit; dropping it silently
/// would hide corruption.
#[test]
fn marks_a_truncated_utf16_sequence() {
    let text = from_utf16le(&[0x41, 0x00, 0x42]);
    assert!(
        text.contains(char::REPLACEMENT_CHARACTER),
        "truncation should be visible, got {text:?}"
    );
}

// -- the ASCII fast path in from_utf16le ------------------------------------
//
// This shortcut decodes UTF-16 by taking every other byte when the text is
// pure ASCII. It is the second-largest saving in a table read, and also the
// easiest place to silently corrupt data, so its boundaries are pinned here.

#[test]
fn ascii_fast_path_matches_the_general_decoder() {
    // Cases either side of the 0x80 boundary, at and around the 8-byte block
    // size the fast path checks, and mixtures that must fall back.
    let cases: Vec<String> = vec![
        String::new(),
        "a".into(),
        "abc".into(),
        "abcd".into(),
        "1234567".into(),   // 7 units: below one block
        "12345678".into(),  // 8 units: exactly two blocks
        "123456789".into(), // 9 units: block plus tail
        "\u{7f}".into(),    // highest ASCII
        "\u{80}".into(),    // lowest non-ASCII, must use the general path
        "caf\u{e9}".into(),
        "Grüße aus Walldorf".into(),
        "日本語テキスト".into(),
        "abcdefg\u{80}".into(),  // non-ASCII in the tail after a full block
        "\u{80}abcdefgh".into(), // non-ASCII in the first block
        "ab\0cd".into(),         // embedded NUL is ASCII and must survive
        "🦀 crab".into(),        // surrogate pair
    ];

    for case in cases {
        let encoded = utf16le(&case);
        assert_eq!(
            from_utf16le(&encoded),
            case,
            "round trip failed for {case:?}"
        );
    }
}

/// Every single code point up to the ASCII boundary, since the fast path keys
/// on exactly that comparison.
#[test]
fn ascii_fast_path_is_exact_at_the_boundary() {
    for code in 0u32..0x200 {
        let Some(ch) = char::from_u32(code) else {
            continue;
        };
        let text: String = std::iter::repeat(ch).take(5).collect();
        assert_eq!(
            from_utf16le(&utf16le(&text)),
            text,
            "U+{code:04X} did not round-trip"
        );
    }
}

/// An odd-length buffer cannot be valid UTF-16 and must not take the fast
/// path silently.
#[test]
fn ascii_fast_path_rejects_an_odd_length_buffer() {
    let text = from_utf16le(&[b'a', 0, b'b']);
    assert!(
        text.contains(char::REPLACEMENT_CHARACTER),
        "odd trailing byte should be marked, got {text:?}"
    );
}

/// Spec VAL-6: the captured `BAPISFLADD-DISTANCE` bytes, produced rather than
/// read. 6162 with a scale of 4 is the same number as 6162.0000 and must give
/// the same bytes, or ABAP reads it ten thousand times too small.
#[test]
fn encodes_a_packed_decimal_to_the_captured_bytes() {
    use erpl_proto_wire::types::{decode_packed_decimal, encode_packed_decimal};

    assert_eq!(
        encode_packed_decimal("6162.0000", 5, 4).unwrap(),
        vec![0x06, 0x16, 0x20, 0x00, 0x0c]
    );
    assert_eq!(
        encode_packed_decimal("6162", 5, 4).unwrap(),
        vec![0x06, 0x16, 0x20, 0x00, 0x0c]
    );
    assert_eq!(
        encode_packed_decimal("-1", 3, 0).unwrap(),
        vec![0x00, 0x00, 0x1d]
    );
    assert_eq!(encode_packed_decimal("0", 2, 0).unwrap(), vec![0x00, 0x0c]);

    // Round trip against the decoder, which the live system has confirmed.
    for (text, width, decimals) in [
        ("6162.0000", 5, 4),
        ("-0.0001", 5, 4),
        ("123456789", 8, 0),
        ("-42.50", 4, 2),
    ] {
        let bytes = encode_packed_decimal(text, width, decimals).expect("encode");
        assert_eq!(bytes.len(), width);
        assert_eq!(decode_packed_decimal(&bytes, decimals).unwrap(), text);
    }
}

/// Digits that would be lost are refused rather than dropped: dropping them
/// changes the value, which is the whole hazard this type carries.
#[test]
fn refuses_a_packed_decimal_that_does_not_fit() {
    use erpl_proto_wire::types::encode_packed_decimal;

    assert!(encode_packed_decimal("1.23456", 5, 4).is_err());
    assert!(encode_packed_decimal("123456789", 2, 0).is_err());
    // The error says what it saw: digits against room, not just "too big".
    assert!(encode_packed_decimal("nonsense", 5, 0).is_err());
    // Trailing zeros beyond the scale are not a loss.
    assert!(encode_packed_decimal("1.20000", 5, 4).is_ok());
}

// -- NUMC: a digit string, right-aligned and zero-padded --------------------
//
// Measured with SAP's PyRFC against `STFC_CONNECTION_BACK`'s `NRBACK` (NUMC 5):
// `"0"` reaches ABAP as zero, so SAP's library right-aligns and zero-pads; a
// value wider than the field is refused (`RFC_CONVERSION_FAILURE`); text that
// is not digits is refused. This encoder blank-padded it like CHAR, so `"0"`
// went out as `"0    "` and ABAP read a different number -- silently.

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

#[test]
fn a_short_numc_is_zero_padded_on_the_left() {
    let numc = |v: RfcValue| encode_value(&v, RfcType::Numc, 10).unwrap();
    assert_eq!(numc(RfcValue::Text("0".into())), utf16("00000"));
    assert_eq!(numc(RfcValue::Text("123".into())), utf16("00123"));
    assert_eq!(numc(RfcValue::Text("12345".into())), utf16("12345"));
    assert_eq!(numc(RfcValue::Int(7)), utf16("00007"));
}

#[test]
fn an_empty_numc_is_the_initial_value() {
    assert_eq!(encode_value(&RfcValue::Text(String::new()), RfcType::Numc, 10).unwrap(), utf16("00000"));
}

#[test]
fn a_numc_that_is_not_digits_or_does_not_fit_is_refused() {
    for bad in ["-1", " 0", "0 ", "1.5", "12a"] {
        assert!(
            encode_value(&RfcValue::Text(bad.into()), RfcType::Numc, 10).is_err(),
            "{bad:?} was accepted"
        );
    }
    assert!(encode_value(&RfcValue::Int(-1), RfcType::Numc, 10).is_err());
    assert!(matches!(
        encode_value(&RfcValue::Text("123456".into()), RfcType::Numc, 10),
        Err(ValueError::TooLong { len: 6, width: 5, .. })
    ));
}

#[test]
fn char_padding_is_unchanged() {
    assert_eq!(encode_value(&RfcValue::Text("ab".into()), RfcType::Char, 8).unwrap(), utf16("ab  "));
}
