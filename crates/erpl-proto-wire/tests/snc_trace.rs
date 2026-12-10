use erpl_proto_wire::cpic::dump_fields;

#[test]
fn snc_trace_reports_framing_instead_of_rfc_parse_errors_or_tokens() {
    let mut frame = b"SNCFRAME\x02\x06\x00\x18\x00\x00\x00\x06\x00\x00\x00\x00\x00\x03\x00\x7e".to_vec();
    frame.extend_from_slice(b"SECRET");
    let summary = dump_fields(&frame);
    assert!(summary.contains("SNC"), "{summary}");
    assert!(summary.contains("header=24"), "{summary}");
    assert!(summary.contains("token=6"), "{summary}");
    assert!(!summary.contains("RFC_PRO"), "{summary}");
    assert!(!summary.contains("SECRET"), "{summary}");
    assert!(!summary.contains("53 45 43 52 45 54"), "{summary}");
}

#[test]
fn incomplete_snc_headers_are_reported_without_dumping_bytes() {
    for len in 8..24 {
        let mut frame = b"SNCFRAME".to_vec();
        frame.resize(len, b'X');
        let summary = dump_fields(&frame);
        assert!(summary.contains("truncated SNC header"), "{summary}");
        assert!(!summary.contains("58 58"), "{summary}");
    }
}
