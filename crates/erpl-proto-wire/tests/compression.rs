//! SAP LZH decompression tests.
//!
//! The fixtures are a genuine oracle: a 7-row read of `DD02L` arrives
//! uncompressed (below the 8192-byte threshold) and is a byte-exact prefix of
//! the compressed 8/16/64-row reads of the same query. Decoding must reproduce
//! it exactly — no SAP system or proprietary SDK required.

use erpl_proto_wire::compress::{
    decompress, inflate, parse_header, CompressError, ALGORITHM_LZH, SAP_HEADER_LEN,
};

const EXPECTED: &[u8] = include_bytes!("fixtures/lzc_expected.bin");
const COMPRESSED_8: &[u8] = include_bytes!("fixtures/lzc_compressed_8.bin");
const COMPRESSED_16: &[u8] = include_bytes!("fixtures/lzc_compressed_16.bin");
const COMPRESSED_64: &[u8] = include_bytes!("fixtures/lzc_compressed_64.bin");

/// The RFC layer wraps the SAP header in an 8-byte prefix (spec TBL-3).
fn sap_stream(blob: &[u8]) -> &[u8] {
    &blob[8..]
}

#[test]
fn parses_the_sap_header() {
    let header = parse_header(sap_stream(COMPRESSED_8)).expect("header");
    assert_eq!(header.uncompressed_len, 8192);
    assert_eq!(header.algorithm, ALGORITHM_LZH);
    // CS_LZH_VERSION is 1, packed with the algorithm as 0x12.
    assert_eq!(header.version, 1);
}

#[test]
fn decompresses_to_the_declared_length() {
    for (blob, expected_len) in [
        (COMPRESSED_8, 8192usize),
        (COMPRESSED_16, 16384),
        (COMPRESSED_64, 65536),
    ] {
        let out = decompress(sap_stream(blob)).expect("decompress");
        assert_eq!(out.len(), expected_len);
    }
}

/// The decisive test: real compressed bytes must reproduce the known plaintext.
#[test]
fn reproduces_the_known_plaintext() {
    for blob in [COMPRESSED_8, COMPRESSED_16, COMPRESSED_64] {
        let out = decompress(sap_stream(blob)).expect("decompress");
        assert!(
            out.len() >= EXPECTED.len(),
            "output shorter than the known prefix"
        );
        assert_eq!(
            &out[..EXPECTED.len()],
            EXPECTED,
            "decompressed data does not match the uncompressed read of the same query"
        );
    }
}

/// The rows are fixed-width, so the output must divide evenly.
#[test]
fn output_splits_into_whole_rows() {
    let out = decompress(sap_stream(COMPRESSED_64)).expect("decompress");
    assert_eq!(out.len() % 1024, 0, "not a whole number of 1024-byte rows");
    assert_eq!(out.len() / 1024, 64);
}

/// Decoded content must be the UTF-16LE it claims to be.
#[test]
fn decompressed_rows_are_readable_text() {
    let out = decompress(sap_stream(COMPRESSED_8)).expect("decompress");
    let text = erpl_proto_wire::types::from_utf16le(&out[..1024]);
    assert!(
        text.contains("/GC1/STR_ALV_SCOPE_LIST"),
        "unexpected first row: {:?}",
        &text[..60.min(text.len())]
    );
}

// -- robustness against hostile input ---------------------------------------

#[test]
fn rejects_a_stream_shorter_than_its_header() {
    assert_eq!(
        decompress(&[0u8; 4]),
        Err(CompressError::TooShort { len: 4 })
    );
}

#[test]
fn rejects_an_algorithm_it_does_not_implement() {
    let mut stream = sap_stream(COMPRESSED_8).to_vec();
    stream[4] = 0x11; // version 1, algorithm 1 = LZC
    assert_eq!(
        decompress(&stream),
        Err(CompressError::UnsupportedAlgorithm { algorithm: 1 })
    );
}

/// A truncated stream must be reported, not decoded into plausible output.
#[test]
fn reports_a_truncated_stream() {
    let stream = sap_stream(COMPRESSED_8);
    let truncated = &stream[..stream.len() / 2];
    assert!(
        matches!(decompress(truncated), Err(CompressError::UnexpectedEnd)),
        "a truncated stream should not decode"
    );
}

/// A corrupt stream must never make the decoder allocate without limit.
#[test]
fn a_corrupt_stream_cannot_exceed_the_declared_length() {
    let stream = sap_stream(COMPRESSED_8);
    for flip in [20usize, 40, 80, 160, 200] {
        let mut corrupt = stream.to_vec();
        if flip < corrupt.len() {
            corrupt[flip] ^= 0xff;
        }
        match decompress(&corrupt) {
            Ok(out) => assert!(
                out.len() <= 8192,
                "corrupt stream produced {} bytes, over the declared 8192",
                out.len()
            ),
            Err(_) => {}
        }
    }
}

/// Random bytes must error rather than panic.
#[test]
fn random_input_never_panics() {
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    for _ in 0..500 {
        let mut buf = vec![0u8; 64];
        for byte in buf.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = seed as u8;
        }
        // A plausible header, so the payload is actually reached.
        buf[0..4].copy_from_slice(&1024u32.to_le_bytes());
        buf[4] = 0x12;
        let _ = decompress(&buf);
    }
}

#[test]
fn an_empty_payload_is_an_error_not_an_empty_result() {
    assert!(inflate(&[], 100).is_err());
}

/// Whatever the caller declares bounds the output, even if the stream would
/// decode to more.
#[test]
fn respects_a_smaller_declared_length() {
    let payload = &sap_stream(COMPRESSED_8)[SAP_HEADER_LEN..];
    let out = inflate(payload, 512);
    match out {
        Ok(v) => assert!(v.len() <= 512),
        Err(CompressError::OutputOverflow { declared }) => assert_eq!(declared, 512),
        Err(e) => panic!("unexpected error: {e}"),
    }
}

/// The inflater copies a back-reference in bulk (`InflateSink::copy_back`);
/// for every distance/length pair it must mean what the byte loop means,
/// overlapping runs included.
#[test]
fn a_bulk_back_copy_means_what_the_byte_loop_means() {
    use erpl_proto_wire::compress::InflateSink;
    let prefix: Vec<u8> = (0..300u32).map(|i| (i * 7 % 251) as u8).collect();
    for distance in 1..=prefix.len() {
        for length in [0usize, 1, 2, 3, distance - 1, distance, distance + 1, 2 * distance + 5, 258] {
            let mut bulk = prefix.clone();
            InflateSink::copy_back(&mut bulk, distance, length);
            let mut slow = prefix.clone();
            let start = slow.len() - distance;
            for k in 0..length {
                let b = slow[start + k];
                slow.push(b);
            }
            assert_eq!(bulk, slow, "distance {distance} length {length}");
        }
    }
}
