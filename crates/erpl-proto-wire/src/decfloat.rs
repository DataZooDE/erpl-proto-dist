//! ABAP `DECFLOAT16` and `DECFLOAT34`.
//!
//! See `docs/spec/14-decfloat.md`.
//!
//! These are IEEE 754-2008 decimal floating point — `decimal64` and
//! `decimal128` — in the **densely packed decimal** encoding, stored
//! little-endian. On the wire they are 8 and 16 bytes, which is *not* what the
//! function interface reports: it says 16 and 34, the number of digits.
//!
//! Decimal floating point is not binary floating point rounded differently. It
//! stores a decimal coefficient and a power of ten, so `1.25` and `0.1` are
//! exact, and a value carries its own precision: `1.20` and `1.2` are distinct
//! representations of the same number. That is the reason SAP uses it for
//! money, and the reason converting through `f64` would be wrong even when it
//! looks right.

use crate::types::ValueError;
use std::sync::OnceLock;

/// Number of bits in the exponent continuation field.
const EXP_BITS_64: u32 = 8;
const EXP_BITS_128: u32 = 12;
/// Exponent bias.
const BIAS_64: i32 = 398;
const BIAS_128: i32 = 6176;
/// Declets in the coefficient continuation.
const DECLETS_64: u32 = 5;
const DECLETS_128: u32 = 11;

/// A decoded decimal: sign, coefficient digits and a power of ten.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Decimal {
    Finite {
        negative: bool,
        coefficient: u128,
        exponent: i32,
    },
    Infinity {
        negative: bool,
    },
    /// A NaN. The sign is kept; the payload is not.
    ///
    /// A NaN payload is a diagnostic channel that ABAP does not expose and no
    /// SAP data carries, so decoding preserves the sign and drops the rest.
    /// That makes `decode` lossy for NaNs specifically, which is stated here
    /// rather than left for someone to discover from a round-trip test.
    NaN {
        negative: bool,
    },
}

/// Decodes a `DECFLOAT16` from its eight wire bytes.
pub fn decode_decimal64(bytes: &[u8]) -> Result<String, ValueError> {
    let raw = take::<8>(bytes)?;
    Ok(render(decode(
        u128::from(u64::from_le_bytes(raw)),
        64,
        EXP_BITS_64,
        BIAS_64,
        DECLETS_64,
    )))
}

/// Decodes a `DECFLOAT34` from its sixteen wire bytes.
pub fn decode_decimal128(bytes: &[u8]) -> Result<String, ValueError> {
    let raw = take::<16>(bytes)?;
    Ok(render(decode(
        u128::from_le_bytes(raw),
        128,
        EXP_BITS_128,
        BIAS_128,
        DECLETS_128,
    )))
}

/// Encodes a decimal string as a `DECFLOAT16`.
pub fn encode_decimal64(text: &str) -> Result<Vec<u8>, ValueError> {
    let value = parse(text, 16)?;
    let bits = encode(value, 64, EXP_BITS_64, BIAS_64, DECLETS_64)?;
    Ok((bits as u64).to_le_bytes().to_vec())
}

/// Encodes a decimal string as a `DECFLOAT34`.
pub fn encode_decimal128(text: &str) -> Result<Vec<u8>, ValueError> {
    let value = parse(text, 34)?;
    let bits = encode(value, 128, EXP_BITS_128, BIAS_128, DECLETS_128)?;
    Ok(bits.to_le_bytes().to_vec())
}

fn take<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ValueError> {
    bytes.try_into().map_err(|_| ValueError::WrongLength {
        expected: N,
        got: bytes.len(),
    })
}

// -- the format itself ------------------------------------------------------

fn decode(bits: u128, width: u32, exp_bits: u32, bias: i32, declets: u32) -> Decimal {
    let negative = (bits >> (width - 1)) & 1 == 1;
    let combination = ((bits >> (width - 6)) & 0x1f) as u32;

    // 11110 is infinity and 11111 a NaN; both ignore everything below.
    if combination == 0b11110 {
        return Decimal::Infinity { negative };
    }
    if combination == 0b11111 {
        return Decimal::NaN { negative };
    }

    // The combination field packs the leading digit together with the top two
    // bits of the exponent, and which is which depends on whether the digit is
    // below eight — the trick that lets a 5-bit field carry both.
    let (lead, exp_top) = if combination >> 3 == 0b11 {
        (8 + (combination & 1), (combination >> 1) & 0b11)
    } else {
        (combination & 0b111, combination >> 3)
    };

    let exp_continuation =
        ((bits >> (width - 6 - exp_bits)) & ((1u128 << exp_bits) - 1)) as u32;
    let biased = ((exp_top as i32) << exp_bits) | exp_continuation as i32;

    let mut coefficient = u128::from(lead);
    for index in (0..declets).rev() {
        let declet = ((bits >> (index * 10)) & 0x3ff) as u16;
        let (a, b, c) = declet_to_digits(declet);
        coefficient = coefficient * 1000 + u128::from(a) * 100 + u128::from(b) * 10 + u128::from(c);
    }

    Decimal::Finite {
        negative,
        coefficient,
        exponent: biased - bias,
    }
}

fn encode(
    value: Decimal,
    width: u32,
    exp_bits: u32,
    bias: i32,
    declets: u32,
) -> Result<u128, ValueError> {
    let (negative, coefficient, exponent) = match value {
        Decimal::Finite {
            negative,
            coefficient,
            exponent,
        } => (negative, coefficient, exponent),
        Decimal::Infinity { negative } => {
            let mut bits = 0b11110u128 << (width - 6);
            if negative {
                bits |= 1u128 << (width - 1);
            }
            return Ok(bits);
        }
        Decimal::NaN { negative } => {
            let mut bits = 0b11111u128 << (width - 6);
            if negative {
                bits |= 1u128 << (width - 1);
            }
            return Ok(bits);
        }
    };

    let biased = exponent.checked_add(bias).ok_or(ValueError::DecimalOutOfRange {
        what: "decimal float exponent",
    })?;
    // The exponent's top two bits live in the combination field, where `11` is
    // reserved for the large-leading-digit form. So the exponent field spans
    // three quarters of its bit width, not all of it: 0..=767 for decimal64
    // and 0..=12287 for decimal128.
    //
    // Allowing the last quarter does not overflow anything — it silently
    // writes a *different number*. `1E+400` came back as
    // `8.000000000000001E-353`, with no error anywhere.
    let max_biased = 3 * (1i32 << exp_bits) - 1;
    if biased < 0 || biased > max_biased {
        return Err(ValueError::DecimalOutOfRange {
            what: "decimal float exponent",
        });
    }

    // The coefficient is split into a leading digit and `declets` groups of
    // three, most significant first.
    let digits = (declets * 3 + 1) as usize;
    let mut all = [0u8; 34];
    let mut rest = coefficient;
    for slot in all[..digits].iter_mut().rev() {
        *slot = (rest % 10) as u8;
        rest /= 10;
    }
    if rest != 0 {
        return Err(ValueError::DecimalOutOfRange {
            what: "decimal float coefficient",
        });
    }

    let lead = all[0];
    let exp_top = ((biased >> exp_bits) & 0b11) as u32;
    let combination = if lead >= 8 {
        0b11000 | (exp_top << 1) | u32::from(lead & 1)
    } else {
        (exp_top << 3) | u32::from(lead)
    };

    let mut bits = 0u128;
    if negative {
        bits |= 1u128 << (width - 1);
    }
    bits |= u128::from(combination) << (width - 6);
    bits |= u128::from((biased as u32) & ((1 << exp_bits) - 1)) << (width - 6 - exp_bits);
    for group in 0..declets as usize {
        let base = 1 + group * 3;
        let declet = digits_to_declet(all[base], all[base + 1], all[base + 2]);
        bits |= u128::from(declet) << ((declets as usize - 1 - group) * 10);
    }
    Ok(bits)
}

// -- densely packed decimal -------------------------------------------------

/// Expands a ten-bit declet into three digits.
///
/// The rules are the IEEE ones. They look arbitrary because they are chosen so
/// that the common case — three digits all below eight — is a plain
/// concatenation, and the rarer cases borrow the spare bit patterns.
fn declet_to_digits(declet: u16) -> (u8, u8, u8) {
    let bit = |n: u16| ((declet >> n) & 1) as u8;
    let b = |hi: u16, mid: u16, lo: u16| (bit(hi) << 2) | (bit(mid) << 1) | bit(lo);

    if bit(3) == 0 {
        return (b(9, 8, 7), b(6, 5, 4), b(2, 1, 0));
    }
    match (bit(2), bit(1)) {
        (0, 0) => (b(9, 8, 7), b(6, 5, 4), 8 | bit(0)),
        (0, 1) => (b(9, 8, 7), 8 | bit(4), (bit(6) << 2) | (bit(5) << 1) | bit(0)),
        (1, 0) => (8 | bit(7), b(6, 5, 4), (bit(9) << 2) | (bit(8) << 1) | bit(0)),
        _ => match (bit(6), bit(5)) {
            (0, 0) => (
                8 | bit(7),
                8 | bit(4),
                (bit(9) << 2) | (bit(8) << 1) | bit(0),
            ),
            (0, 1) => (
                8 | bit(7),
                (bit(9) << 2) | (bit(8) << 1) | bit(4),
                8 | bit(0),
            ),
            (1, 0) => (b(9, 8, 7), 8 | bit(4), 8 | bit(0)),
            _ => (8 | bit(7), 8 | bit(4), 8 | bit(0)),
        },
    }
}

/// Packs three digits into a declet.
///
/// Built by inverting [`declet_to_digits`] rather than from a second copy of
/// the rules. Two independently written tables that disagree in one entry is
/// exactly the kind of fault that survives every test but one value, and the
/// round-trip test over all thousand combinations would not catch it if both
/// sides shared the mistake.
fn digits_to_declet(a: u8, b: u8, c: u8) -> u16 {
    static TABLE: OnceLock<[u16; 1000]> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = [0u16; 1000];
        for declet in 0..1024u16 {
            let (x, y, z) = declet_to_digits(declet);
            let index = usize::from(x) * 100 + usize::from(y) * 10 + usize::from(z);
            // Several declets decode to the same digits; the canonical one is
            // the smallest, which is what an encoder must emit.
            if table[index] == 0 || declet < table[index] {
                table[index] = declet;
            }
        }
        // Zero is a legitimate declet for 000, which the rule above cannot
        // distinguish from "unset".
        table[0] = 0;
        table
    });
    table[usize::from(a) * 100 + usize::from(b) * 10 + usize::from(c)]
}

// -- text -------------------------------------------------------------------

/// Renders a decimal the way the IEEE specification's `to-scientific-string`
/// does: plain notation when the value reads naturally that way, and an
/// exponent when it would otherwise need a run of zeros.
fn render(value: Decimal) -> String {
    let (negative, coefficient, exponent) = match value {
        Decimal::Finite {
            negative,
            coefficient,
            exponent,
        } => (negative, coefficient, exponent),
        Decimal::Infinity { negative } => {
            return if negative { "-Infinity".into() } else { "Infinity".into() }
        }
        Decimal::NaN { negative } => return if negative { "-NaN".into() } else { "NaN".into() },
    };

    let digits = coefficient.to_string();
    let adjusted = exponent + digits.len() as i32 - 1;
    let sign = if negative { "-" } else { "" };

    if exponent <= 0 && adjusted >= -6 {
        let point = digits.len() as i32 + exponent;
        let text = if point <= 0 {
            format!("0.{}{}", "0".repeat((-point) as usize), digits)
        } else if (point as usize) < digits.len() {
            format!("{}.{}", &digits[..point as usize], &digits[point as usize..])
        } else {
            digits
        };
        return format!("{sign}{text}");
    }

    let mantissa = if digits.len() == 1 {
        digits
    } else {
        format!("{}.{}", &digits[..1], &digits[1..])
    };
    format!("{sign}{mantissa}E{}{}", if adjusted < 0 { "-" } else { "+" }, adjusted.abs())
}

/// Parses a decimal string into sign, coefficient and exponent.
///
/// Accepts plain and exponential notation, and keeps trailing zeros: `1.20`
/// and `1.2` are different representations in decimal floating point, and
/// normalising them away would change what the receiver stores.
fn parse(text: &str, max_digits: usize) -> Result<Decimal, ValueError> {
    let text = text.trim();
    let lower = text.to_ascii_lowercase();
    match lower.trim_start_matches(['+', '-']) {
        "inf" | "infinity" => {
            return Ok(Decimal::Infinity {
                negative: text.starts_with('-'),
            })
        }
        "nan" => {
            return Ok(Decimal::NaN {
                negative: text.starts_with('-'),
            })
        }
        _ => {}
    }

    let (mantissa, exponent) = match lower.split_once('e') {
        Some((m, e)) => (
            m,
            e.parse::<i32>().map_err(|_| ValueError::NotANumber)?,
        ),
        None => (lower.as_str(), 0),
    };

    let negative = mantissa.starts_with('-');
    let mantissa = mantissa.trim_start_matches(['+', '-']);
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((w, f)) => (w, f),
        None => (mantissa, ""),
    };
    if whole.is_empty() && fraction.is_empty() {
        return Err(ValueError::NotANumber);
    }

    let digits: String = whole.chars().chain(fraction.chars()).collect();
    if !digits.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValueError::NotANumber);
    }
    // Leading zeros carry no precision, and dropping them is what lets a value
    // written as 0000001.25 still fit.
    let trimmed = digits.trim_start_matches('0');
    let significant = if trimmed.is_empty() { "0" } else { trimmed };
    if significant.len() > max_digits {
        return Err(ValueError::DecimalOutOfRange {
            what: "decimal float coefficient",
        });
    }

    // The written exponent is adjusted by the number of fraction digits, and
    // both come from the caller: `1.0e-2147483648` overflows the subtraction
    // before anything checks the range.
    let exponent = exponent
        .checked_sub(fraction.len() as i32)
        .ok_or(ValueError::DecimalOutOfRange {
            what: "decimal float exponent",
        })?;

    Ok(Decimal::Finite {
        negative,
        coefficient: significant.parse::<u128>().map_err(|_| ValueError::NotANumber)?,
        exponent,
    })
}
