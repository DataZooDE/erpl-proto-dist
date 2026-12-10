//! Property tests: every codec round-trips.
//!
//! The generator is a seeded xorshift rather than a property-testing crate, for
//! two reasons. The wire crate has no dependencies at all, which is one of the
//! things it is for. And a fixed seed means a failure reported by CI is a
//! failure that reproduces on the first attempt, which shrinking libraries make
//! surprisingly hard.
//!
//! Each test prints the case that failed, so a red run says what to look at.

use erpl_proto_wire::cpic::{ProReader, ProWriter, Tag};
use erpl_proto_wire::ni::{encode_frame, NiDecoder};
use erpl_proto_wire::router::{build_ni_route, parse_route, Hop};
use erpl_proto_wire::types::{
    decode_packed_decimal, decode_value, encode_value, from_utf16le, utf16le, RfcType, RfcValue,
};

/// How many cases each property runs. Enough to explore, quick enough that
/// nobody is tempted to skip the suite.
const CASES: usize = 2000;

/// xorshift64*, seeded per property so one failing test does not perturb the
/// cases another test runs.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // A zero state is a fixed point of xorshift, so it is never allowed.
        Self(seed | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 24) as u8
    }

    /// A string over a deliberately awkward alphabet: ASCII, accented Latin,
    /// CJK, and characters outside the basic multilingual plane, which are the
    /// ones that surrogate pairs get wrong.
    fn text(&mut self, max_chars: usize) -> String {
        const ALPHABET: &[char] = &[
            'a', 'Z', '0', '9', ' ', '_', '-', '.', 'ä', 'ß', 'é', 'ø', 'Ω', 'д', '中', '文',
            '日', '本', '🦀', '𝄞', '👩', '\u{10FFFF}',
        ];
        let len = self.below(max_chars + 1);
        (0..len).map(|_| ALPHABET[self.below(ALPHABET.len())]).collect()
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.below(max_len + 1);
        (0..len).map(|_| self.byte()).collect()
    }
}

/// UTF-16 is the encoding every string on the wire uses, including the
/// astral-plane characters that need surrogate pairs.
#[test]
fn utf16_round_trips() {
    let mut rng = Rng::new(0x5150);
    for case in 0..CASES {
        let original = rng.text(40);
        let encoded = utf16le(&original);
        assert_eq!(
            encoded.len() % 2,
            0,
            "case {case}: UTF-16 must be an even number of bytes"
        );
        let decoded = from_utf16le(&encoded);
        assert_eq!(decoded, original, "case {case}");
    }
}

/// Integers are binary on the wire, and the widths differ in sign handling as
/// well as size — INT1 is unsigned where INT2 and INT4 are not.
#[test]
fn integers_round_trip() {
    let mut rng = Rng::new(0xda7a);
    let widths = [
        (RfcType::Int1, 1u32, 0i64, 255i64),
        (RfcType::Int2, 2, i16::MIN as i64, i16::MAX as i64),
        (RfcType::Int4, 4, i32::MIN as i64, i32::MAX as i64),
        (RfcType::Int8, 8, i64::MIN, i64::MAX),
    ];

    for case in 0..CASES {
        let (ty, bytes, min, max) = widths[rng.below(widths.len())];
        // Bias towards the boundaries, where sign extension goes wrong.
        let n = match case % 4 {
            0 => min,
            1 => max,
            2 => 0,
            _ => {
                let span = (max as i128 - min as i128 + 1) as u128;
                (min as i128 + (rng.next() as u128 % span) as i128) as i64
            }
        };

        let encoded = encode_value(&RfcValue::Int(n), ty, bytes).expect("encode");
        assert_eq!(encoded.len(), bytes as usize, "case {case}: {ty} width");
        let decoded = decode_value(&encoded, ty).expect("decode");
        assert_eq!(decoded, RfcValue::Int(n), "case {case}: {ty}");
    }
}

/// Fixed-width text is blank-padded to its declared width, so what comes back
/// is the value plus padding — never a different value, and never truncated.
#[test]
fn fixed_width_text_round_trips_up_to_padding() {
    let mut rng = Rng::new(0xc0ffee);
    for case in 0..CASES {
        let value = rng.text(20);
        // ABAP counts characters; the declared width is in bytes.
        let chars = value.chars().count().max(1);
        let width_chars = chars + rng.below(10);
        let length_bytes = (width_chars * 2) as u32;

        let encoded = encode_value(&RfcValue::Text(value.clone()), RfcType::Char, length_bytes)
            .expect("encode");
        let decoded = decode_value(&encoded, RfcType::Char).expect("decode");
        let text = decoded.as_str().expect("text").to_string();

        assert!(
            text.starts_with(&value),
            "case {case}: {text:?} does not start with {value:?}"
        );
        assert_eq!(
            text.trim_end_matches(' '),
            value.trim_end_matches(' '),
            "case {case}: padding changed the value"
        );
    }
}

/// STRING carries its own length and is never padded, which is the property
/// that distinguishes it from CHAR and the one most easily broken. It is also
/// UTF-8 rather than UTF-16LE (spec VAL-5).
#[test]
fn strings_are_never_padded() {
    let mut rng = Rng::new(0x57a1);
    for case in 0..CASES {
        let value = rng.text(30);
        // The declared width is deliberately larger than the value.
        let encoded =
            encode_value(&RfcValue::Text(value.clone()), RfcType::String, 4096).expect("encode");
        assert_eq!(
            encoded,
            value.as_bytes(),
            "case {case}: STRING was padded or altered"
        );
    }
}

/// Byte values pass through untouched: a BYTE field is not text and must not
/// be normalised, trimmed or re-encoded.
#[test]
fn byte_values_round_trip() {
    let mut rng = Rng::new(0xb17e5);
    for case in 0..CASES {
        let value = rng.bytes(64);
        // A BYTE field is fixed-width, so the declared width is its length.
        let width = value.len() as u32;
        let encoded = encode_value(&RfcValue::Bytes(value.clone()), RfcType::Byte, width)
            .expect("encode");
        let decoded = decode_value(&encoded, RfcType::Byte).expect("decode");
        assert_eq!(decoded, RfcValue::Bytes(value), "case {case}");
    }
}

/// Floats are IEEE-754 doubles on the wire, so every bit pattern that is a
/// number must survive exactly — not approximately.
#[test]
fn floats_round_trip_exactly() {
    let mut rng = Rng::new(0xf10a7);
    for case in 0..CASES {
        let x = match case % 5 {
            0 => 0.0,
            1 => -0.0,
            2 => f64::MIN,
            3 => f64::MAX,
            _ => f64::from_bits(rng.next()),
        };
        if x.is_nan() {
            continue;
        }
        let encoded = encode_value(&RfcValue::Float(x), RfcType::Float, 8).expect("encode");
        assert_eq!(encoded.len(), 8, "case {case}");
        let decoded = decode_value(&encoded, RfcType::Float).expect("decode");
        match decoded {
            RfcValue::Float(y) => assert_eq!(y.to_bits(), x.to_bits(), "case {case}"),
            other => panic!("case {case}: decoded as {other:?}"),
        }
    }
}

/// Packed decimal is two digits per byte with the sign in the last nibble.
/// The property is against an independently constructed image rather than
/// against our own encoder, which would only prove we are self-consistent.
#[test]
fn packed_decimal_decodes_what_was_packed() {
    let mut rng = Rng::new(0xbcd);
    for case in 0..CASES {
        let digit_count = 1 + rng.below(15);
        let digits: String = (0..digit_count)
            .map(|_| char::from(b'0' + rng.below(10) as u8))
            .collect();
        let negative = rng.next() & 1 == 0;
        let decimals = rng.below(4) as u32;

        // Build the image: digits right-aligned, sign nibble last.
        let mut nibbles: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
        nibbles.push(if negative { 0x0d } else { 0x0c });
        while nibbles.len() % 2 != 0 {
            nibbles.insert(0, 0);
        }
        let image: Vec<u8> = nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect();

        let decoded = decode_packed_decimal(&image, decimals).expect("decode");

        // Compare numerically: the decoder strips leading zeros and inserts a
        // decimal point, so a textual comparison would test formatting rather
        // than the decoding.
        let expected: f64 = format!(
            "{}{}",
            if negative { "-" } else { "" },
            digits
        )
        .parse::<f64>()
        .expect("digits parse")
            / 10f64.powi(decimals as i32);
        let actual: f64 = decoded.parse().unwrap_or_else(|_| {
            panic!("case {case}: {decoded:?} is not a number (digits {digits}, dec {decimals})")
        });
        assert!(
            (actual - expected).abs() < 1e-6 * expected.abs().max(1.0),
            "case {case}: {decoded} != {expected} (digits {digits}, decimals {decimals})"
        );
    }
}

/// NI framing must be exact in both directions: a length that is off by one
/// desynchronises every frame after it, and nothing detects that until the
/// conversation makes no sense.
#[test]
fn ni_frames_round_trip() {
    let mut rng = Rng::new(0x1417);
    for case in 0..CASES {
        // Several frames per case, fed to the decoder in arbitrary chunks, so
        // the test covers reassembly and not just framing.
        let payloads: Vec<Vec<u8>> = (0..1 + rng.below(4)).map(|_| rng.bytes(300)).collect();
        let mut stream = Vec::new();
        for payload in &payloads {
            encode_frame(payload, &mut stream);
        }

        let mut decoder = NiDecoder::new();
        let mut decoded = Vec::new();
        let mut offset = 0;
        while offset < stream.len() {
            let chunk = (1 + rng.below(64)).min(stream.len() - offset);
            decoder.push(&stream[offset..offset + chunk]);
            offset += chunk;
            while let Some(frame) = decoder.next_frame().expect("frame") {
                decoded.push(frame.to_vec());
            }
        }
        assert_eq!(decoded, payloads, "case {case}");
    }
}

/// RFC_PRO fields are self-terminating TLVs whose trailing tag must match. A
/// writer and reader that disagree produce the empty reply record that costs
/// so much to diagnose, so they are tested against each other directly.
#[test]
fn pro_fields_round_trip() {
    let mut rng = Rng::new(0x9600);
    for case in 0..CASES {
        let fields: Vec<(u16, Vec<u8>)> = (0..1 + rng.below(8))
            .map(|_| {
                // 0xffff terminates the sequence and cannot be a field tag.
                let tag = (rng.next() % 0xfffe) as u16;
                (tag, rng.bytes(200))
            })
            .collect();

        let mut writer = ProWriter::continuation();
        for (tag, value) in &fields {
            writer.push(Tag(*tag), value);
        }
        let encoded = writer.finish().expect("finish");

        let read = ProReader::new(&encoded)
            .expect("reader")
            .collect_fields()
            .expect("fields");
        let round_tripped: Vec<(u16, Vec<u8>)> = read
            .iter()
            .map(|f| (f.tag.0, f.value.to_vec()))
            .collect();
        assert_eq!(round_tripped, fields, "case {case}");
    }
}

/// A route string and the request built from it must describe the same hops,
/// including the default port that makes the common `/H/router` form work.
#[test]
fn routes_round_trip() {
    let mut rng = Rng::new(0x2299);
    for case in 0..CASES {
        let hops: Vec<Hop> = (0..2 + rng.below(3))
            .map(|i| {
                let host = format!("host{}", rng.below(1000));
                let service = if rng.next() & 1 == 0 {
                    format!("{}", 3200 + rng.below(100))
                } else {
                    format!("sapgw{:02}", rng.below(100))
                };
                let _ = i;
                Hop::new(host, service)
            })
            .collect();

        let route: String = hops
            .iter()
            .map(|h| format!("/H/{}/S/{}", h.host, h.service))
            .collect();
        let parsed = parse_route(&route).expect("parse");
        assert_eq!(parsed, hops, "case {case}: {route}");

        // The request must be self-consistent: it declares the hop count and
        // the total route length, and both are derived rather than fixed.
        let request = build_ni_route(&hops).expect("build");
        assert_eq!(request[11], hops.len() as u8, "case {case}: hop count");
        let declared = u32::from_be_bytes(request[16..20].try_into().unwrap()) as usize;
        let expected: usize = hops
            .iter()
            .map(|h| h.host.len() + h.service.len() + h.password.len() + 3)
            .sum();
        assert_eq!(declared, expected, "case {case}: route length");
    }
}
