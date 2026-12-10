//! RFC_PRO field framing (spec PRO-2, PRO-11).

use erpl_proto_wire::cpic::{ProReader, ProWriter, Tag};


/// Spec PRO-11: a value too big for the u16 length declares `0xffff` and
/// carries its real length as a u32. Read as a plain 65535-byte value the
/// closing tag lands inside the data, and the stream looks desynchronised —
/// which is what ODP's 99 857-byte `E_XML` package did.
#[test]
fn a_value_over_64k_carries_an_extended_length() {
    let big = vec![0xabu8; 99_857];
    let mut writer = ProWriter::continuation();
    writer.push(Tag::PARAMETER_NAME, b"E_XML");
    writer.push(Tag::PARAMETER_VALUE, &big);
    let message = writer.finish().expect("finish");

    // The header is written the way the server writes it.
    let start = message.len() - (99_857 + 2 + 8 + 6);
    assert_eq!(&message[start..start + 2], &[0x02, 0x03]);
    assert_eq!(&message[start + 2..start + 4], &[0xff, 0xff]);
    assert_eq!(
        u32::from_be_bytes([
            message[start + 4],
            message[start + 5],
            message[start + 6],
            message[start + 7]
        ]),
        99_857
    );

    let fields = ProReader::new(&message)
        .expect("reader")
        .collect_fields()
        .expect("parse");
    assert_eq!(fields[1].tag, Tag::PARAMETER_VALUE);
    assert_eq!(fields[1].value, &big[..]);
}

/// Exactly 65535 bytes takes the extended form too: `0xffff` in the u16 always
/// means "a u32 follows", so there is no length it can express directly.
#[test]
fn a_value_of_exactly_64k_minus_one_is_extended_too() {
    for len in [65_534usize, 65_535, 65_536] {
        let value = vec![7u8; len];
        let mut writer = ProWriter::continuation();
        writer.push(Tag::PARAMETER_VALUE, &value);
        let message = writer.finish().expect("finish");
        let fields = ProReader::new(&message)
            .expect("reader")
            .collect_fields()
            .expect("parse");
        assert_eq!(fields[0].value.len(), len, "round trip of {len} bytes");
        assert_eq!(fields[0].value, &value[..]);
    }
}
