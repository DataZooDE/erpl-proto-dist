//! Independent SDK headers: see docs/spec/12-snc.md, SNC-9.
use erpl_proto_snc::{decode_frame, encode_frame, FrameKind};

const SHORT: &[u8] = include_bytes!("fixtures/sdk-short-header.bin");
const LONG: &[u8] = include_bytes!("fixtures/sdk-long-header.bin");

#[test]
fn opening_length_matches_sdk_for_different_partner_names() {
    for fixture in [SHORT, LONG] {
        let header = u16::from_be_bytes([fixture[10], fixture[11]]) as usize;
        let frame = encode_frame(FrameKind::InitiatorToken, Some(&fixture[32..header]), b"TEST").unwrap();
        assert_eq!(&frame[10..12], &fixture[10..12], "SDK header length {header}");
        assert_eq!(&frame[24..header], &fixture[24..header]);
        assert_eq!(&frame[header..header + 4], b"TEST");
    }
}

#[test]
fn decodes_independent_sdk_headers_without_round_tripping() {
    for fixture in [SHORT, LONG] {
        assert_eq!(decode_frame(fixture).unwrap(), b"TEST");
    }
}

#[test]
fn announcement_must_fit_the_whole_u16_header_not_just_its_own_length() {
    let name = vec![0; u16::MAX as usize - 31];
    assert!(encode_frame(FrameKind::InitiatorToken, Some(&name), b"").is_err());
    let frame = encode_frame(FrameKind::InitiatorToken, Some(&name[..name.len()-1]), b"TEST").unwrap();
    assert_eq!(&frame[10..12], &u16::MAX.to_be_bytes());
    assert_eq!(decode_frame(&frame).unwrap(), b"TEST");
}

#[test]
fn rejects_header_lengths_inside_the_fixed_header() {
    for len in 0u16..24 {
        let mut frame = encode_frame(FrameKind::Wrapped, None, b"TEST").unwrap();
        frame[10..12].copy_from_slice(&len.to_be_bytes());
        assert!(decode_frame(&frame).is_err(), "header length {len}");
    }
}

#[test]
fn rejects_header_beyond_record_even_with_no_token() {
    let mut frame = encode_frame(FrameKind::Wrapped, None, b"").unwrap();
    frame[10..12].copy_from_slice(&4096u16.to_be_bytes());
    assert!(decode_frame(&frame).is_err());
}

#[test]
fn rejects_truncated_extension_prefix() {
    for len in 25u16..30 {
        let mut frame = SHORT.to_vec();
        frame[10..12].copy_from_slice(&len.to_be_bytes());
        assert!(decode_frame(&frame).is_err(), "header length {len}");
    }
}

#[test]
fn extension_cannot_consume_the_token_or_adapter_data() {
    let mut frame = SHORT.to_vec();
    frame[28..30].copy_from_slice(&36u16.to_be_bytes());
    // 30 + 36 fits the record, but exceeds its 62-byte header.
    assert!(decode_frame(&frame).is_err());
}

#[test]
fn requires_the_declared_adapter_data_to_be_present() {
    let mut frame = encode_frame(FrameKind::AcceptorToken, None, b"TEST").unwrap();
    frame.pop();
    assert!(decode_frame(&frame).is_err());
}

#[test]
fn rejects_extreme_token_and_data_lengths_without_overflow() {
    for field in [12, 16] {
        let mut frame = encode_frame(FrameKind::Wrapped, None, b"TEST").unwrap();
        frame[field..field+4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode_frame(&frame).is_err(), "length field {field}");
    }
}

#[test]
fn all_truncations_of_sdk_frame_are_rejected() {
    for fixture in [SHORT, LONG] {
        for len in 0..fixture.len() {
            assert!(decode_frame(&fixture[..len]).is_err(), "prefix {len}");
        }
    }
}

#[test]
fn permits_transport_trailer_after_complete_frame() {
    let mut frame = SHORT.to_vec();
    frame.extend_from_slice(&[0, 0, 0, 66, 0, 0, 0x85, 0]);
    assert_eq!(decode_frame(&frame).unwrap(), b"TEST");
}
