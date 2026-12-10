//! Offline tests for PARAMS row decoding, so the layout rules are pinned
//! without needing a live system.

use erpl_proto::meta::{decode_param_row, Direction, RfcType};

/// Builds a PARAMS row per spec META-2.
fn row(dir: char, name: &str, ref_type: &str, ty: char, length: u32) -> Vec<u8> {
    let mut chars = vec![' '; 92];
    chars[0] = dir;
    for (i, c) in name.chars().take(30).enumerate() {
        chars[1 + i] = c;
    }
    for (i, c) in ref_type.chars().take(30).enumerate() {
        chars[31 + i] = c;
    }
    chars[91] = ty;

    let mut row = Vec::with_capacity(402);
    for c in chars {
        row.extend_from_slice(&(c as u16).to_le_bytes());
    }
    row.extend_from_slice(&0u32.to_le_bytes()); // 184: position
    row.extend_from_slice(&0u32.to_le_bytes()); // 188: offset
    row.extend_from_slice(&length.to_le_bytes()); // 192: length, little-endian
    row.resize(402, 0);
    row
}

#[test]
fn decodes_a_char_parameter() {
    let meta = decode_param_row(&row('I', "REQUTEXT", "SYST", 'C', 510)).expect("decode");
    assert_eq!(meta.name, "REQUTEXT");
    assert_eq!(meta.direction, Direction::Import);
    assert_eq!(meta.ty, RfcType::Char);
    assert_eq!(meta.length_bytes, 510);
    assert_eq!(meta.length_chars(), 255);
    assert_eq!(meta.ref_type, "SYST");
}

#[test]
fn decodes_every_direction_code() {
    for (code, expected) in [
        ('I', Direction::Import),
        ('E', Direction::Export),
        ('C', Direction::Changing),
        ('T', Direction::Table),
        ('X', Direction::Exception),
    ] {
        let meta = decode_param_row(&row(code, "P", "T", 'C', 2)).expect("decode");
        assert_eq!(meta.direction, expected, "code {code}");
    }
}

#[test]
fn decodes_the_observed_type_codes() {
    for (code, expected) in [
        ('C', RfcType::Char),
        ('N', RfcType::Numc),
        ('D', RfcType::Date),
        ('I', RfcType::Int4),
        ('X', RfcType::Byte),
        ('g', RfcType::String),
        ('y', RfcType::XString),
        ('u', RfcType::Structure),
        ('v', RfcType::DeepStructure),
        ('h', RfcType::Table),
    ] {
        let meta = decode_param_row(&row('I', "P", "T", code, 0)).expect("decode");
        assert_eq!(meta.ty, expected, "code {code}");
    }
}

/// An unfamiliar type must not make the whole interface undescribable.
#[test]
fn preserves_an_unknown_type_code() {
    let meta = decode_param_row(&row('I', "P", "T", 'Z', 4)).expect("decode");
    assert_eq!(meta.ty, RfcType::Unknown('Z'));
}

/// Rows arrive from the network, so a short one must not panic.
#[test]
fn rejects_a_short_row_without_panicking() {
    assert!(decode_param_row(&[]).is_none());
    assert!(decode_param_row(&vec![0u8; 195]).is_none());
    assert!(decode_param_row(&vec![0u8; 196]).is_some());
}

#[test]
fn classifies_padding_behaviour() {
    assert!(RfcType::Char.is_fixed_width_text());
    assert!(RfcType::Numc.is_fixed_width_text());
    assert!(RfcType::Date.is_fixed_width_text());
    // Variable-length and numeric types must never be blank-padded.
    assert!(!RfcType::String.is_fixed_width_text());
    assert!(!RfcType::Int4.is_fixed_width_text());
    assert!(RfcType::String.is_variable_length());
    assert!(RfcType::Table.is_complex());
}
