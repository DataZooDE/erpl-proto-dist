//! Adversarial scalability / large-payload tests for the pure-decode paths.
//!
//! None of these need a server: they exercise the buffer-sizing and allocation
//! behaviour of the NI decoder, the RFC_PRO field parser's extended-length
//! form, and the LZH inflater against inputs that are large or that *declare*
//! themselves large — a hostile peer must not be able to drive an allocation or
//! a loop from an attacker-controlled length field.

use erpl_proto_wire::compress::decompress;
use erpl_proto_wire::cpic::{ProReader, ProWriter, Tag};
use erpl_proto_wire::ni::{encode_frame, NiDecoder, NiError, DEFAULT_MAX_PAYLOAD_LEN};

/// Builds a minimal, *well-formed-header* SAP LZH stream whose 8-byte header
/// declares `declared` uncompressed bytes but whose payload is a few junk
/// bytes. The point is that the declared size is attacker-controlled and
/// independent of the actual input size.
fn crafted_lzh(declared: u32) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&declared.to_le_bytes()); // uncompressed_len (u32 LE)
    data.push(0x12); // version 1, algorithm 2 (LZH)
    data.extend_from_slice(&[0x1f, 0x9d, 0x00]); // magic + flag => 8-byte header
    data.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // junk deflate payload
    data
}

/// DECOMPRESSION BOMB: the LZH inflater eagerly reserves the *declared*
/// uncompressed size before decoding a single byte, and that size is a
/// u32 read straight from the (untrusted) stream header. A 12-byte input can
/// therefore force a ~4 GiB reservation. Under any address-space limit the
/// process aborts rather than returning an error.
///
/// This test proves the eager reservation by watching VmPeak jump for an input
/// that then errors out immediately. It does not itself abort (the runner has
/// A tiny stream declaring a huge uncompressed size must NOT pre-allocate that
/// size. Before the fix a 12-byte input declaring 2 GB reserved ~2 GB and could
/// abort the process under an address-space limit.
///
/// Asserted behaviourally rather than via VmPeak: `VmPeak` is a process-wide
/// high-water mark, so reading it around one call races every other test in the
/// binary. Instead, a stream declaring 4 GB and the same stream declaring 1 KB
/// must now behave identically -- both fail fast on the malformed data -- which
/// they cannot if the declared size still drives a reservation, since the 4 GB
/// reservation would abort the process.
#[test]
fn lzh_inflate_does_not_preallocate_the_declared_size() {
    // A four-gigabyte declaration from a twelve-byte input: fatal if reserved.
    let huge = decompress(&crafted_lzh(4_000_000_000));
    // The same shape declaring a kilobyte.
    let small = decompress(&crafted_lzh(1_000));
    // Both are malformed and both must simply error, the huge one no
    // differently from the small one.
    assert!(huge.is_err(), "a 4 GB-declared bomb must error, not allocate");
    assert!(small.is_err());
    assert_eq!(
        std::mem::discriminant(huge.as_ref().unwrap_err()),
        std::mem::discriminant(small.as_ref().unwrap_err()),
        "the declared size must not change how the stream is handled"
    );
}

fn status_kb(key: &str) -> i64 {
    let Ok(s) = std::fs::read_to_string("/proc/self/status") else {
        return -1;
    };
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(-1);
        }
    }
    -1
}

/// A frame one byte over the ceiling is rejected, not truncated or allocated.
#[test]
fn ni_frame_above_the_cap_is_refused() {
    let mut dec = NiDecoder::new();
    // Only the 4-byte length prefix is fed; the decoder must reject on the
    // declared size alone, before waiting for (or allocating) the body.
    let declared = (DEFAULT_MAX_PAYLOAD_LEN + 1) as u32;
    dec.push(&declared.to_be_bytes());
    match dec.next_frame() {
        Err(NiError::PayloadTooLarge { declared: d, limit }) => {
            assert_eq!(d, DEFAULT_MAX_PAYLOAD_LEN + 1);
            assert_eq!(limit, DEFAULT_MAX_PAYLOAD_LEN);
        }
        other => panic!("expected PayloadTooLarge, got {other:?}"),
    }
}

/// After a single large frame is consumed, the decoder compacts its live bytes
/// but the underlying Vec keeps the large capacity for the life of the
/// connection. This test documents that retention: `buffered_len()` drops to
/// zero, yet the allocation is not returned to the OS.
///
/// A small frame size keeps the test fast; the retention is structural, not
/// After a large frame is consumed the decoder returns the reservation to the
/// allocator: a connection that once saw an 8 MB frame must not pin 8 MB of
/// capacity for the rest of its life on a now-empty buffer.
#[test]
fn ni_buffer_shrinks_after_a_large_frame() {
    let mut dec = NiDecoder::new();
    let big = vec![0u8; 8 * 1024 * 1024];
    let mut framed = Vec::new();
    encode_frame(&big, &mut framed);
    dec.push(&framed);
    let frame = dec.next_frame().expect("decode").expect("one frame");
    assert_eq!(frame.len(), big.len());
    assert!(dec.buffer_capacity() >= big.len(), "held the big frame");

    // Feed and consume a tiny frame so compaction runs.
    let mut small = Vec::new();
    encode_frame(b"x", &mut small);
    dec.push(&small);
    let _ = dec.next_frame().expect("decode small");
    assert_eq!(dec.buffered_len(), 0);
    // The 8 MB reservation is released; a modest working capacity is kept.
    assert!(
        dec.buffer_capacity() < 1024 * 1024,
        "capacity not returned: {} bytes still reserved",
        dec.buffer_capacity()
    );
}

/// The extended-length (`0xffff` u16 -> u32) field form round-trips a value far
/// larger than a u16 can express, and costs exactly one allocation of the
/// value's size on the write side and none on the read side.
#[test]
fn pro_extended_length_field_roundtrips_multi_megabyte_value() {
    let big = vec![0x41u8; 5 * 1024 * 1024];
    let mut w = ProWriter::continuation();
    w.push(Tag::PARAMETER_VALUE, &big);
    let msg = w.finish().expect("finish");

    let mut reader = ProReader::new(&msg).expect("reader");
    let field = reader.next_field().expect("read").expect("a field");
    assert_eq!(field.tag, Tag::PARAMETER_VALUE);
    // Borrowed, not copied: the value slice points into `msg`.
    assert_eq!(field.value.len(), big.len());
    assert!(field.value.iter().all(|&b| b == 0x41));
    assert!(reader.next_field().expect("end").is_none());
}

/// A crafted extended-length header declaring a huge value against a tiny
/// buffer is rejected as Truncated, and — crucially — the reader never
/// allocates the declared size (it borrows from the input, so it cannot).
#[test]
fn pro_extended_length_that_overruns_is_truncated_not_allocated() {
    // tag=0x0203, len=0xffff (extended), u32 len = 4 GiB, then no data.
    let mut buf = Vec::new();
    buf.extend_from_slice(&Tag::PARAMETER_VALUE.0.to_be_bytes());
    buf.extend_from_slice(&0xffffu16.to_be_bytes());
    buf.extend_from_slice(&0xffff_ffffu32.to_be_bytes());
    // Only 3 bytes of "value" follow — nowhere near 4 GiB.
    buf.extend_from_slice(&[0, 0, 0]);

    let before = status_kb("VmRSS:");
    let mut reader = ProReader::new(&buf).expect("reader");
    let err = reader.next_field().expect_err("must reject");
    let after = status_kb("VmRSS:");
    // No large allocation happened: the parser borrows, it does not reserve.
    assert!(
        after - before < 4096,
        "parser allocated {}, KB expected ~0",
        after - before
    );
    eprintln!("extended-length overrun rejected as {err:?}, RSS delta {} KB", after - before);
}
