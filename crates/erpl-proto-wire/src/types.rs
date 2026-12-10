//! ABAP data types and their on-wire encoding.
//!
//! See `docs/spec/05-metadata.md` for the type codes and `06-values.md` for
//! how values of each type are represented.

use core::fmt;

/// Parameter direction (spec META-3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Import,
    Export,
    Changing,
    Table,
    Exception,
    Unknown(char),
}

impl Direction {
    pub fn from_code(code: char) -> Self {
        match code {
            'I' => Direction::Import,
            'E' => Direction::Export,
            'C' => Direction::Changing,
            'T' => Direction::Table,
            'X' => Direction::Exception,
            other => Direction::Unknown(other),
        }
    }

    /// Whether the client supplies this parameter.
    pub fn is_input(self) -> bool {
        matches!(self, Direction::Import | Direction::Changing | Direction::Table)
    }

    /// Whether the server returns this parameter.
    pub fn is_output(self) -> bool {
        matches!(self, Direction::Export | Direction::Changing | Direction::Table)
    }
}

/// ABAP data type (spec META-4).
///
/// Codes we have not observed on a live system are still recognised, and
/// genuinely unknown ones are preserved rather than rejected — refusing to
/// describe a function because one parameter uses an unfamiliar type would make
/// the whole function unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfcType {
    Char,
    Numc,
    Date,
    Time,
    /// Packed decimal (BCD).
    Bcd,
    Float,
    Int1,
    Int2,
    Int4,
    Int8,
    /// Fixed-length binary.
    Byte,
    /// Variable-length text.
    String,
    /// Variable-length binary.
    XString,
    DecFloat16,
    DecFloat34,
    /// Timestamp: eight bytes of 100-nanosecond ticks. See [`crate::utclong`].
    Utclong,
    /// Flat structure — fields are all fixed-width.
    Structure,
    /// Deep structure — contains a string, xstring or nested table.
    DeepStructure,
    Table,
    Unknown(char),
}

impl RfcType {
    pub fn from_code(code: char) -> Self {
        match code {
            'C' => RfcType::Char,
            'N' => RfcType::Numc,
            'D' => RfcType::Date,
            'T' => RfcType::Time,
            'P' => RfcType::Bcd,
            'F' => RfcType::Float,
            'b' => RfcType::Int1,
            's' => RfcType::Int2,
            'I' => RfcType::Int4,
            '8' => RfcType::Int8,
            'X' => RfcType::Byte,
            'g' => RfcType::String,
            'y' => RfcType::XString,
            // Spec META-4: `a` is DECFLOAT16 and `e` is DECFLOAT34. Both were
            // guessed wrong at first ('e' and 'f'), which typed a DECFLOAT16
            // as an unknown character field and a DECFLOAT34 as a decimal64 --
            // half its digits, decoded from half its bytes.
            'a' => RfcType::DecFloat16,
            'e' => RfcType::DecFloat34,
            // Spec META-4: `p` is UTCLONG. Unrecognised it decoded to nothing
            // at all, so a timestamp export simply arrived empty.
            'p' => RfcType::Utclong,
            'u' => RfcType::Structure,
            'v' => RfcType::DeepStructure,
            'h' => RfcType::Table,
            other => RfcType::Unknown(other),
        }
    }

    /// Whether values are text that ABAP stores blank-padded to a fixed width.
    ///
    /// This is the property that decides whether a value must be padded before
    /// being sent; it is not the same as "is textual".
    pub fn is_fixed_width_text(self) -> bool {
        matches!(
            self,
            RfcType::Char | RfcType::Numc | RfcType::Date | RfcType::Time
        )
    }

    /// Whether the type carries its own length rather than a declared one.
    pub fn is_variable_length(self) -> bool {
        matches!(self, RfcType::String | RfcType::XString)
    }

    pub fn is_complex(self) -> bool {
        matches!(
            self,
            RfcType::Structure | RfcType::DeepStructure | RfcType::Table
        )
    }
}

impl fmt::Display for RfcType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RfcType::Unknown(c) => write!(f, "Unknown({c})"),
            other => write!(f, "{other:?}"),
        }
    }
}


/// A typed RFC value.
///
/// Deliberately small: ABAP's date, time and numeric-text types are stored as
/// fixed-width characters, so they are carried as strings rather than being
/// converted to a date library's types. That keeps this crate dependency-free
/// and, more importantly, lossless — ABAP permits `00000000` as a date, which
/// no real calendar type can represent.
#[derive(Debug, Clone, PartialEq)]
pub enum RfcValue {
    /// Any of the fixed-width character types, plus STRING.
    Text(String),
    Int(i64),
    Float(f64),
    Bytes(Vec<u8>),
    /// A value whose encoding is not established, kept as it arrived.
    ///
    /// One parameter nobody asked about must not fail a whole call —
    /// `RRBA_CONVERT_PACKED_NUMBER` returns six values of which two have types
    /// we cannot decode, and rejecting the reply outright loses the four that
    /// are perfectly readable. Keeping the bytes under a name that says
    /// "undecoded" reports the limit without pretending the bytes are text.
    Undecoded { ty: RfcType, bytes: Vec<u8> },
}

impl RfcValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RfcValue::Text(t) => Some(t),
            _ => None,
        }
    }

    /// The raw bytes of a value we could not decode.
    pub fn undecoded(&self) -> Option<(RfcType, &[u8])> {
        match self {
            RfcValue::Undecoded { ty, bytes } => Some((*ty, bytes)),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            RfcValue::Int(i) => Some(*i),
            _ => None,
        }
    }
}

impl From<&str> for RfcValue {
    fn from(v: &str) -> Self {
        RfcValue::Text(v.to_string())
    }
}
impl From<String> for RfcValue {
    fn from(v: String) -> Self {
        RfcValue::Text(v)
    }
}
impl From<i64> for RfcValue {
    fn from(v: i64) -> Self {
        RfcValue::Int(v)
    }
}
impl From<i32> for RfcValue {
    fn from(v: i32) -> Self {
        RfcValue::Int(v as i64)
    }
}
impl From<f64> for RfcValue {
    fn from(v: f64) -> Self {
        RfcValue::Float(v)
    }
}
impl From<Vec<u8>> for RfcValue {
    fn from(v: Vec<u8>) -> Self {
        RfcValue::Bytes(v)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    /// The value's Rust type does not suit the parameter's ABAP type.
    TypeMismatch { expected: RfcType, got: &'static str },
    /// The integer does not fit the declared width.
    OutOfRange { value: i64, ty: RfcType },
    /// The type is not one this layer encodes (structures and tables are
    /// handled by the container layer, not here).
    Unsupported(RfcType),
    /// A decimal float whose bytes are not the width the type requires.
    WrongLength { expected: usize, got: usize },
    /// Text that is not a number where one was required.
    NotANumber,
    /// A decimal float outside what the format can hold.
    DecimalOutOfRange { what: &'static str },
    /// A fixed-width binary value longer than the parameter's declared width.
    TooLong {
        len: usize,
        width: usize,
        ty: RfcType,
    },
    /// A value arrived whose type this layer cannot decode. Reported rather
    /// than rendered as text, because a packed decimal read as UTF-16 produces
    /// plausible-looking nonsense.
    Undecodable { ty: RfcType, bytes: usize },
}

impl fmt::Display for ValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ValueError::TypeMismatch { expected, got } => {
                write!(f, "cannot encode a {got} value as ABAP {expected}")
            }
            ValueError::WrongLength { expected, got } => write!(
                f,
                "a decimal float needs {expected} bytes, got {got}"
            ),
            ValueError::NotANumber => write!(f, "not a number"),
            ValueError::DecimalOutOfRange { what } => {
                write!(f, "{what} is outside what the format can hold")
            }
            ValueError::OutOfRange { value, ty } => {
                write!(f, "{value} does not fit in an ABAP {ty}")
            }
            ValueError::Unsupported(ty) => write!(f, "ABAP {ty} is not a scalar value"),
            ValueError::TooLong { len, width, ty } => write!(
                f,
                "{len} bytes do not fit an ABAP {ty} of width {width}"
            ),
            ValueError::Undecodable { ty, bytes } => write!(
                f,
                "cannot decode {bytes} bytes as ABAP {ty}: the encoding is not \
                 implemented, and reading it as text would produce plausible nonsense"
            ),
        }
    }
}

impl core::error::Error for ValueError {}

/// Encodes text as UTF-16LE (spec PRO-6).
pub fn utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

/// Decodes UTF-16LE.
///
/// Unconditional: after codepage negotiation every textual value is UTF-16LE
/// (spec PRO-6), so the encoding is known from context and must not be guessed.
/// An earlier version sniffed for "every odd byte is zero", which silently
/// mis-decoded any text outside Latin-1 -- `日本語` has non-zero high bytes and
/// came back as mojibake. Use [`decode_text_auto`] where the phase genuinely is
/// ambiguous.
pub fn from_utf16le(bytes: &[u8]) -> String {
    let mut text = if let Some(ascii) = decode_ascii_fast(bytes) {
        ascii
    } else {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    };
    // An odd trailing byte cannot be part of a UTF-16 unit. Marking it keeps
    // the corruption visible rather than dropping it silently; invalid
    // surrogates are already marked by `from_utf16_lossy`.
    if bytes.len() % 2 == 1 {
        text.push(char::REPLACEMENT_CHARACTER);
    }
    text
}

/// Fast path for UTF-16LE that is entirely ASCII.
///
/// Business data from SAP is overwhelmingly ASCII stored as UTF-16, so every
/// second byte is zero and the general decoder's per-unit work is wasted.
/// Checking eight bytes at a time and then taking every other byte measured
/// about five times faster, and UTF-16 decoding is the second largest cost in
/// a table read after decompression.
///
/// Returns `None` when any unit is non-ASCII, so the general path handles
/// everything this shortcut cannot.
fn decode_ascii_fast(bytes: &[u8]) -> Option<String> {
    if bytes.len() % 2 != 0 {
        return None;
    }

    // Four UTF-16 units at a time: every high byte must be zero and every low
    // byte below 0x80.
    const ASCII_MASK: u64 = 0xff80_ff80_ff80_ff80;
    let mut i = 0;
    while i + 8 <= bytes.len() {
        let chunk = u64::from_le_bytes(bytes[i..i + 8].try_into().ok()?);
        if chunk & ASCII_MASK != 0 {
            return None;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i + 1] != 0 || bytes[i] >= 0x80 {
            return None;
        }
        i += 2;
    }

    let mut out = Vec::with_capacity(bytes.len() / 2);
    out.extend(bytes.iter().step_by(2).copied());
    // SAFETY-equivalent: every byte was checked to be below 0x80 above, so the
    // result is valid UTF-8. `from_utf8` keeps that guarantee checked rather
    // than asserted, and its cost is negligible next to what was saved.
    String::from_utf8(out).ok()
}

/// Decodes text whose encoding depends on the connection phase.
///
/// The logon exchange happens before codepage negotiation completes, so its
/// fields are ASCII while everything afterwards is UTF-16LE. This is the only
/// place the ambiguity is real, and the heuristic is confined to it: values
/// carrying actual business data always go through [`from_utf16le`].
pub fn decode_text_auto(bytes: &[u8]) -> String {
    let looks_utf16 =
        !bytes.is_empty() && bytes.len() % 2 == 0 && bytes.iter().skip(1).step_by(2).any(|&b| b == 0);
    if looks_utf16 {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(text) = String::from_utf16(&units) {
            return text;
        }
    }
    String::from_utf8_lossy(bytes).to_string()
}

/// Encodes a value for a parameter of type `ty` and declared width
/// `length_bytes`.
///
/// Spec VAL-1: fixed-width character types are blank-padded to their declared
/// width and integers are binary little-endian. Sending an integer as text is
/// rejected by the server with "Incorrect field length".
pub fn encode_value(value: &RfcValue, ty: RfcType, length_bytes: u32) -> Result<Vec<u8>, ValueError> {
    match ty {
        // A type the interface reports but we do not model is sent as text,
        // unpadded: the declared width is unknown too, so padding would be a
        // guess. This matches what an unknown *parameter name* already does,
        // and lets ABAP produce the complaint if the value is wrong.
        // Spec VAL-5: a STRING is UTF-8 in both directions, where every
        // fixed-width text type is UTF-16LE. Sent as UTF-16 the server does
        // not understand it -- and says so in ABAP rather than on the wire,
        // so nothing about the reply points at an encoding.
        RfcType::String => match value {
            RfcValue::Undecoded { bytes, .. } => Ok(bytes.clone()),
            RfcValue::Bytes(_) => Err(ValueError::TypeMismatch {
                expected: ty,
                got: "bytes",
            }),
            RfcValue::Text(t) => Ok(t.as_bytes().to_vec()),
            RfcValue::Int(i) => Ok(i.to_string().into_bytes()),
            RfcValue::Float(x) => Ok(x.to_string().into_bytes()),
        },

        // NUMC is a digit string, right-aligned and zero-padded to its width:
        // what SAP's library makes of `"0"` for a NUMC 5 is `00000`, and a value
        // wider than the field, or one that is not digits, it refuses. Padding
        // it with blanks like CHAR -- `"0    "` -- silently sent ABAP a different
        // number (measured with `STFC_CONNECTION_BACK`'s `NRBACK`). Empty is the
        // initial value, all zeros.
        RfcType::Numc => {
            let text = match value {
                RfcValue::Text(t) => t.clone(),
                RfcValue::Int(i) if *i >= 0 => i.to_string(),
                RfcValue::Int(_) | RfcValue::Float(_) => return Err(ValueError::NotANumber),
                RfcValue::Bytes(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "bytes",
                    })
                }
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
            };
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ValueError::NotANumber);
            }
            let width = (length_bytes / 2) as usize;
            if text.len() > width {
                return Err(ValueError::TooLong { len: text.len(), width, ty });
            }
            Ok(utf16le(&format!("{text:0>width$}")))
        }

        RfcType::Char
        | RfcType::Date
        | RfcType::Time
        | RfcType::Unknown(_) => {
            let text = match value {
                RfcValue::Text(t) => t.clone(),
                RfcValue::Int(i) => i.to_string(),
                RfcValue::Float(x) => x.to_string(),
                RfcValue::Bytes(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "bytes",
                    })
                }
                // A value that arrived undecoded goes back exactly as it came:
                // there is nothing to convert it from.
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
            };
            // An empty or blank DATE or TIME is its initial value, which is
            // zeros: SAP's library sends RFCDATE="" as `00000000` (measured),
            // and blanks in a date are not initial to ABAP but invalid.
            if matches!(ty, RfcType::Date | RfcType::Time) && text.trim().is_empty() {
                return Ok(utf16le(&"0".repeat((length_bytes / 2) as usize)));
            }
            // An unknown type carries no width to pad to.
            let padded = if matches!(ty, RfcType::Unknown(_)) {
                text
            } else {
                let width = (length_bytes / 2) as usize;
                if text.chars().count() >= width {
                    text
                } else {
                    format!("{text:<width$}")
                }
            };
            Ok(utf16le(&padded))
        }

        // A UTCLONG is written as text, like the other date and time types --
        // but it is eight binary bytes on the wire, not blank-padded
        // characters, so it cannot ride along with them.
        RfcType::Utclong => {
            let text = match value {
                RfcValue::Text(t) => t.clone(),
                RfcValue::Int(i) => return Ok((*i as u64).to_le_bytes().to_vec()),
                RfcValue::Bytes(bytes) => return Ok(bytes.clone()),
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
                RfcValue::Float(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "float",
                    })
                }
            };
            crate::utclong::encode(&text).map_err(|_| ValueError::TypeMismatch {
                expected: ty,
                got: "text that is not YYYY-MM-DD HH:MM:SS.fffffff",
            })
        }

        RfcType::DecFloat16 | RfcType::DecFloat34 => {
            // Text is the only faithful source: an f64 cannot express 0.1
            // exactly, so encoding one would put a different number on the
            // wire than the caller wrote.
            let text = match value {
                RfcValue::Text(t) => t.clone(),
                RfcValue::Int(i) => i.to_string(),
                RfcValue::Bytes(bytes) => return Ok(bytes.clone()),
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
                RfcValue::Float(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "a binary float, which cannot hold a decimal exactly",
                    })
                }
            };
            if ty == RfcType::DecFloat16 {
                crate::decfloat::encode_decimal64(&text)
            } else {
                crate::decfloat::encode_decimal128(&text)
            }
        }

        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => {
            let n = match value {
                RfcValue::Int(i) => *i,
                RfcValue::Text(t) => t.trim().parse().map_err(|_| ValueError::TypeMismatch {
                    expected: ty,
                    got: "non-numeric text",
                })?,
                RfcValue::Float(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "float",
                    })
                }
                RfcValue::Bytes(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "bytes",
                    })
                }
                // A value that arrived undecoded goes back exactly as it came:
                // there is nothing to convert it from.
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
            };
            encode_int(n, ty)
        }

        RfcType::Float => {
            let x = match value {
                RfcValue::Float(x) => *x,
                RfcValue::Int(i) => *i as f64,
                RfcValue::Text(t) => t.trim().parse().map_err(|_| ValueError::TypeMismatch {
                    expected: ty,
                    got: "non-numeric text",
                })?,
                RfcValue::Bytes(_) => {
                    return Err(ValueError::TypeMismatch {
                        expected: ty,
                        got: "bytes",
                    })
                }
                // A value that arrived undecoded goes back exactly as it came:
                // there is nothing to convert it from.
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
            };
            Ok(x.to_le_bytes().to_vec())
        }

        RfcType::Byte | RfcType::XString => match value {
            RfcValue::Bytes(b) => {
                let mut out = b.clone();
                // Fixed-width binary is zero-padded, never truncated: dropping
                // trailing bytes would lose data silently, so an over-long
                // value is refused instead.
                if ty == RfcType::Byte {
                    let width = length_bytes as usize;
                    if out.len() > width {
                        return Err(ValueError::TooLong {
                            len: out.len(),
                            width,
                            ty,
                        });
                    }
                    out.resize(width, 0);
                }
                Ok(out)
            }
            RfcValue::Text(t) => Ok(t.as_bytes().to_vec()),
            _ => Err(ValueError::TypeMismatch {
                expected: ty,
                got: "non-binary",
            }),
        },

        // A structure or table is sent as its flat byte image, zero-padded to
        // the declared width. The layout is the caller's to produce, from the
        // DDIC definition; this layer only sizes it.
        RfcType::Structure | RfcType::DeepStructure | RfcType::Table => match value {
            RfcValue::Bytes(b) => {
                let width = length_bytes as usize;
                if width > 0 && b.len() > width {
                    return Err(ValueError::TooLong {
                        len: b.len(),
                        width,
                        ty,
                    });
                }
                let mut out = b.clone();
                if width > 0 {
                    out.resize(width, 0);
                }
                Ok(out)
            }
            // A value that arrived undecoded goes back as it came -- but only
            // the *padding* is skipped, not the width check.
            //
            // The declared width is the row padded to its alignment, while a
            // caller holding real bytes has the width its fields occupy (spec
            // TBL-1): `SSTATE` is 616 both ways, but `SUPPORTABILITY_INFO`
            // declares 112 and the reference sends the 108 its fields need.
            // Padded to the declared width, ABAP refuses the whole call.
            //
            // Skipping the length check as well would be a wider hole than
            // the problem: every caller of this function -- ordinary calls,
            // server replies, tables -- could then send a structure longer
            // than its declared width, and nothing here would notice.
            RfcValue::Undecoded { bytes, .. } => {
                let width = length_bytes as usize;
                if width > 0 && bytes.len() > width {
                    return Err(ValueError::TooLong {
                        len: bytes.len(),
                        width,
                        ty,
                    });
                }
                Ok(bytes.clone())
            }
            _ => Err(ValueError::TypeMismatch {
                expected: ty,
                got: "non-binary",
            }),
        },

        other => Err(ValueError::Unsupported(other)),
    }
}

fn encode_int(n: i64, ty: RfcType) -> Result<Vec<u8>, ValueError> {
    let fits = match ty {
        RfcType::Int1 => (0..=255).contains(&n),
        RfcType::Int2 => (i16::MIN as i64..=i16::MAX as i64).contains(&n),
        RfcType::Int4 => (i32::MIN as i64..=i32::MAX as i64).contains(&n),
        RfcType::Int8 => true,
        _ => false,
    };
    if !fits {
        return Err(ValueError::OutOfRange { value: n, ty });
    }
    Ok(match ty {
        RfcType::Int1 => vec![n as u8],
        RfcType::Int2 => (n as i16).to_le_bytes().to_vec(),
        RfcType::Int4 => (n as i32).to_le_bytes().to_vec(),
        RfcType::Int8 => n.to_le_bytes().to_vec(),
        _ => unreachable!("guarded by `fits`"),
    })
}

/// Decodes a received value according to its declared type.
///
/// Returns an error rather than a plausible-looking wrong value: a short
/// integer buffer must not become zero, and a type whose encoding is not
/// implemented must not be rendered as text.
pub fn decode_value(bytes: &[u8], ty: RfcType) -> Result<RfcValue, ValueError> {
    let need = |n: usize| -> Result<(), ValueError> {
        if bytes.len() < n {
            Err(ValueError::Undecodable {
                ty,
                bytes: bytes.len(),
            })
        } else {
            Ok(())
        }
    };

    Ok(match ty {
        RfcType::Int1 => {
            need(1)?;
            RfcValue::Int(bytes[0] as i64)
        }
        RfcType::Int2 => {
            need(2)?;
            RfcValue::Int(i16::from_le_bytes([bytes[0], bytes[1]]) as i64)
        }
        RfcType::Int4 => {
            need(4)?;
            RfcValue::Int(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as i64)
        }
        RfcType::Int8 => {
            need(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes[..8]);
            RfcValue::Int(i64::from_le_bytes(a))
        }
        RfcType::Float => {
            need(8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(&bytes[..8]);
            RfcValue::Float(f64::from_le_bytes(a))
        }
        // Spec VAL-6: the scale lives in the field's DDIC metadata, not in
        // the bytes. Callers that have it use `decode_value_scaled`; without
        // it the digits are all this can report.
        RfcType::Bcd => RfcValue::Text(decode_packed_decimal(bytes, 0)?),
        // A structure or table value is a container whose layout comes from
        // metadata. Handing back the raw bytes is not a guess -- interpreting
        // them as text would be.
        RfcType::Structure | RfcType::DeepStructure | RfcType::Table => {
            RfcValue::Bytes(bytes.to_vec())
        }
        RfcType::Byte | RfcType::XString => RfcValue::Bytes(bytes.to_vec()),
        // Decimal floating point, kept as text. Converting to f64 would defeat
        // the point of the type: 0.1 is exact here and is not in binary, and
        // 1.20 carries a precision that a float cannot represent at all.
        RfcType::DecFloat16 => {
            RfcValue::Text(crate::decfloat::decode_decimal64(&bytes[..DECFLOAT16_BYTES.min(bytes.len())])?)
        }
        RfcType::DecFloat34 => {
            RfcValue::Text(crate::decfloat::decode_decimal128(&bytes[..DECFLOAT34_BYTES.min(bytes.len())])?)
        }
        // Spec VAL-3: STRING values arrive NUL-terminated. The terminator is
        // framing, not content, so it is stripped -- but only for STRING: a
        // CHAR field may legitimately contain NUL bytes.
        // Spec VAL-5: UTF-8, NUL-terminated, not the UTF-16LE every
        // fixed-width text type uses.
        RfcType::String => RfcValue::Text(
            String::from_utf8_lossy(bytes)
                .trim_end_matches('\0')
                .to_string(),
        ),
        RfcType::Char | RfcType::Numc | RfcType::Date | RfcType::Time => {
            RfcValue::Text(from_utf16le(bytes))
        }
        // Text, in ABAP's own rendering. The initial value has none, and comes
        // back empty rather than as a date it does not mean.
        RfcType::Utclong => {
            need(crate::utclong::UTCLONG_BYTES)?;
            RfcValue::Text(crate::utclong::decode(bytes).map_err(|_| ValueError::Undecodable {
                ty,
                bytes: bytes.len(),
            })?)
        }
        // Encodings we have not established. Reporting is the only honest
        // option: rendering a packed decimal or a decimal float as UTF-16
        // yields text that looks like data.
        other => {
            return Err(ValueError::Undecodable {
                ty: other,
                bytes: bytes.len(),
            })
        }
    })
}

/// Decodes a value as it arrives at a *server*.
///
/// A call reaching a registered server is encoded for the destination's
/// Unicode setting, and A4H's default is non-Unicode:
///
/// | kind | inbound | in a reply |
/// |---|---|---|
/// | fixed-width text (CHAR, NUMC, DATE, TIME) | one byte per character, Latin-1 | UTF-16LE |
/// | `STRING` | UTF-8, no padding | UTF-16LE |
/// | `XSTRING`, raw bytes | the bytes | the bytes |
/// | integers, floats | little-endian binary | the same |
///
/// So the two directions do not agree, and a server that decodes a request
/// with the reply's rules gets CJK out of Latin-1 text. Text outside Latin-1
/// never arrives at all: ABAP substitutes `#` before sending, which is a
/// property of the destination rather than of this decoder.
/// As [`encode_value`], with the decimal scale the DDIC declares (spec VAL-6).
///
/// A packed decimal cannot be encoded without it: the digits alone do not say
/// where the point belongs.
pub fn encode_value_scaled(
    value: &RfcValue,
    ty: RfcType,
    length_bytes: u32,
    decimals: u32,
) -> Result<Vec<u8>, ValueError> {
    match ty {
        RfcType::Bcd => {
            let text = match value {
                RfcValue::Text(text) => text.clone(),
                RfcValue::Int(i) => i.to_string(),
                RfcValue::Float(x) => x.to_string(),
                RfcValue::Undecoded { bytes, .. } => return Ok(bytes.clone()),
                RfcValue::Bytes(bytes) => return Ok(bytes.clone()),
            };
            encode_packed_decimal(&text, length_bytes as usize, decimals)
        }
        _ => encode_value(value, ty, length_bytes),
    }
}

/// As [`decode_value`], with the decimal scale the DDIC declares for the field.
///
/// Spec VAL-6: a packed decimal carries its digits and its sign, and nothing
/// about where the point goes — `BAPISFLADD-DISTANCE` arrives as `06 16 20 00
/// 0c` and is 6162.0000, not 61620000. The scale is in the metadata, so a
/// decoder that ignores it is wrong by a factor of ten thousand while looking
/// entirely plausible.
pub fn decode_value_scaled(
    bytes: &[u8],
    ty: RfcType,
    decimals: u32,
) -> Result<RfcValue, ValueError> {
    match ty {
        RfcType::Bcd => Ok(RfcValue::Text(decode_packed_decimal(bytes, decimals)?)),
        _ => decode_value(bytes, ty),
    }
}

pub fn decode_inbound_value(bytes: &[u8], ty: RfcType) -> Result<RfcValue, ValueError> {
    decode_inbound_value_scaled(bytes, ty, 0)
}

/// As [`decode_inbound_value`], with the field's declared decimal scale
/// (spec VAL-6).
pub fn decode_inbound_value_scaled(
    bytes: &[u8],
    ty: RfcType,
    decimals: u32,
) -> Result<RfcValue, ValueError> {
    match ty {
        // STRING is UTF-8 on the way in, where every other text type is a
        // single-byte codepage. Lossless, and the only inbound text that is.
        RfcType::String => Ok(RfcValue::Text(
            String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string(),
        )),
        _ if ty.is_fixed_width_text() => {
            Ok(RfcValue::Text(bytes.iter().map(|&b| b as char).collect()))
        }
        _ => decode_value_scaled(bytes, ty, decimals),
    }
}

/// Wire width of a `DECFLOAT16`. The function interface reports 16, which is
/// the number of digits rather than bytes, so the declared length cannot be
/// used to size these.
pub const DECFLOAT16_BYTES: usize = 8;
/// Wire width of a `DECFLOAT34`.
pub const DECFLOAT34_BYTES: usize = 16;

/// Places the decimal point in an already-decoded packed decimal.
///
/// Spec VAL-6: decoding a *parameter* cannot know the scale — it is in the
/// DDIC element, which costs a call to look up — so the digits are decoded
/// first and scaled once the scale is known. The two directions must agree:
/// decoded unscaled and re-encoded scaled, a value grows by `decimals` digits
/// every round trip, and ODP's 23-digit pointer overflowed its own field on
/// the way back.
pub fn scale_digits(text: &str, decimals: u32) -> String {
    if decimals == 0 || text.contains('.') {
        return text.to_string();
    }
    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", text),
    };
    if !digits.chars().all(|c| c.is_ascii_digit()) {
        return text.to_string();
    }
    let scale = decimals as usize;
    let padded = format!("{digits:0>width$}", width = scale + 1);
    let split = padded.len() - scale;
    format!("{sign}{}.{}", &padded[..split], &padded[split..])
}

/// Encodes ABAP packed decimal (type P), the inverse of
/// [`decode_packed_decimal`].
///
/// Spec VAL-6: the scale is not in the bytes, so the caller supplies it. The
/// text is scaled to exactly `decimals` places — `6162` with a scale of 4 is
/// the same number as `6162.0000` and must produce the same bytes, or ABAP
/// reads it as ten thousand times too small.
pub fn encode_packed_decimal(
    text: &str,
    width_bytes: usize,
    decimals: u32,
) -> Result<Vec<u8>, ValueError> {
    if width_bytes == 0 {
        return Err(ValueError::WrongLength {
            expected: 1,
            got: 0,
        });
    }
    let text = text.trim();
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let (whole, fraction) = match rest.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (rest, ""),
    };
    if !whole.chars().all(|c| c.is_ascii_digit()) || !fraction.chars().all(|c| c.is_ascii_digit()) {
        return Err(ValueError::NotANumber);
    }

    // Scale to exactly `decimals` places, rejecting digits that would be lost:
    // silently dropping them changes the value, which is the whole hazard this
    // type carries.
    let scale = decimals as usize;
    let mut digits = String::with_capacity(whole.len() + scale);
    digits.push_str(whole);
    if fraction.len() > scale {
        if fraction[scale..].chars().any(|c| c != '0') {
            return Err(ValueError::DecimalOutOfRange {
                what: "more decimal places than the field declares",
            });
        }
        digits.push_str(&fraction[..scale]);
    } else {
        digits.push_str(fraction);
        for _ in fraction.len()..scale {
            digits.push('0');
        }
    }

    let digits = digits.trim_start_matches('0');
    // One nibble of the last byte is the sign, so the rest hold the digits.
    let room = width_bytes * 2 - 1;
    if digits.len() > room {
        return Err(ValueError::TooLong {
            len: digits.len(),
            width: room,
            ty: RfcType::Bcd,
        });
    }
    let padded = format!("{digits:0>room$}");

    let mut nibbles: Vec<u8> = padded.bytes().map(|b| b - b'0').collect();
    // `C` positive, `D` negative: what the reference implementation writes, and
    // what the decoder above reads back.
    nibbles.push(if negative { 0x0d } else { 0x0c });
    Ok(nibbles.chunks(2).map(|p| (p[0] << 4) | p[1]).collect())
}

/// Decodes ABAP packed decimal (type P).
///
/// Two digits per byte, with the final low nibble carrying the sign: `D` is
/// negative, anything else positive. `decimals` inserts the decimal point.
pub fn decode_packed_decimal(bytes: &[u8], decimals: u32) -> Result<String, ValueError> {
    if bytes.is_empty() {
        return Err(ValueError::Undecodable {
            ty: RfcType::Bcd,
            bytes: 0,
        });
    }

    let mut digits = String::with_capacity(bytes.len() * 2);
    for (i, byte) in bytes.iter().enumerate() {
        let high = byte >> 4;
        let low = byte & 0x0f;
        if high > 9 {
            return Err(ValueError::Undecodable {
                ty: RfcType::Bcd,
                bytes: bytes.len(),
            });
        }
        digits.push((b'0' + high) as char);
        // The last low nibble is the sign, not a digit.
        if i + 1 < bytes.len() {
            if low > 9 {
                return Err(ValueError::Undecodable {
                    ty: RfcType::Bcd,
                    bytes: bytes.len(),
                });
            }
            digits.push((b'0' + low) as char);
        }
    }

    let negative = (bytes[bytes.len() - 1] & 0x0f) == 0x0d;
    let trimmed = digits.trim_start_matches('0');
    let trimmed = if trimmed.is_empty() { "0" } else { trimmed };

    let mut out = String::new();
    if negative {
        out.push('-');
    }
    if decimals == 0 {
        out.push_str(trimmed);
    } else {
        let d = decimals as usize;
        let padded = format!("{trimmed:0>width$}", width = d + 1);
        let split = padded.len() - d;
        out.push_str(&padded[..split]);
        out.push('.');
        out.push_str(&padded[split..]);
    }
    Ok(out)
}

#[cfg(test)]
mod initial_temporal_tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    }

    /// An empty or blank DATE or TIME is its initial value, and goes as zeros.
    /// Measured: SAP's PyRFC sends STFC_STRUCTURE's RFCDATE="" as `00000000`
    /// and RFCTIME="" as `000000` (captured with the LD_PRELOAD shim). Padding
    /// with blanks sent ABAP an invalid date -- and since an initial date reads
    /// back as "" in the pyrfc binding, every read-modify-write did that.
    #[test]
    fn an_empty_or_blank_date_or_time_is_sent_as_zeros() {
        for value in ["", "        "] {
            assert_eq!(text(&encode_value(&RfcValue::Text(value.into()), RfcType::Date, 16).unwrap()), "00000000");
        }
        for value in ["", "      "] {
            assert_eq!(text(&encode_value(&RfcValue::Text(value.into()), RfcType::Time, 12).unwrap()), "000000");
        }
        // Anything else is untouched, and CHAR still pads with blanks.
        assert_eq!(text(&encode_value(&RfcValue::Text("20261120".into()), RfcType::Date, 16).unwrap()), "20261120");
        assert_eq!(text(&encode_value(&RfcValue::Text(String::new()), RfcType::Char, 8).unwrap()), "    ");
    }
}
