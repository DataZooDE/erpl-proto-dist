//! Function metadata.
//!
//! See `docs/spec/05-metadata.md`. Character parameters are fixed-width in
//! ABAP and must be padded to their declared length, so a call cannot be
//! encoded correctly without knowing the interface.

use crate::error::Result;

pub use erpl_proto_wire::types::{Direction, RfcType};

/// One parameter of a function interface.
#[derive(Debug, Clone)]
pub struct ParameterMeta {
    pub name: String,
    pub direction: Direction,
    pub ty: RfcType,
    /// Declared width in bytes; 0 for variable-length types and exceptions.
    pub length_bytes: u32,
    /// DDIC type the parameter refers to (structure or data element).
    pub ref_type: String,
    pub ref_field: String,
}

impl ParameterMeta {
    /// Width in characters, for the fixed-width text types.
    ///
    /// Spec META-2: lengths are reported in bytes and text is UTF-16, so a
    /// character count is half the byte count.
    pub fn length_chars(&self) -> usize {
        (self.length_bytes / 2) as usize
    }

    /// Whether this parameter carries a table, whichever way it says so.
    ///
    /// Both halves are needed and neither is sufficient:
    ///
    /// - A classic `TABLES` parameter says so in its **direction**, and its
    ///   `ty` is the *row's* type -- matching on `ty` alone drops it (BXML-13).
    /// - A `CHANGING` parameter may itself be typed `Table`, and then the
    ///   direction says `Changing` -- matching on direction alone drops *it*.
    ///   `S_APCRFC_PACKED` is one: `T` and `TT` are `CHANGING` tables.
    ///
    /// Dropped, such a parameter takes the scalar path: basXML refuses it
    /// locally ("a Table cannot be rendered from a structured value") and the
    /// classic encoder sends something ABAP short-dumps on with
    /// `CALL_FUNCTION_ILLEGAL_DATA_TYP`. Neither names the parameter.
    pub fn is_table(&self) -> bool {
        matches!(self.direction, Direction::Table) || matches!(self.ty, RfcType::Table)
    }

    /// Whether the classic encoding carries this parameter in the deep
    /// section: a deep structure (spec DEEP-1), or a table outside the TABLES
    /// position (spec DEEP-7).
    ///
    /// Such a parameter reaches a caller as a `DeepElement` tree, never as a
    /// flat image -- its members may themselves be tables and structures. A
    /// basXML reply must deliver it the same way (spec BXML-14): imaged, a
    /// nested table member is refused as "a Table cannot be rendered from a
    /// structured value", naming a member no function declares (issue #60).
    pub fn is_deep(&self) -> bool {
        matches!(self.ty, RfcType::DeepStructure)
            || (matches!(self.ty, RfcType::Table) && !matches!(self.direction, Direction::Table))
    }
}

/// A function's interface.
#[derive(Debug, Clone)]
pub struct FunctionMeta {
    pub name: String,
    pub parameters: Vec<ParameterMeta>,
    /// Whether the server says this module may be serialized as basXML.
    ///
    /// Spec BXML-10: the server answers `REMOTE_BASXML_SUPPORTED` with `X` for
    /// a module whose `TFDIR-FMODE` is `X`, and the reference then uses basXML
    /// for it without being asked. False when the attribute is absent, so a
    /// server that does not answer it gets the classic encoding.
    pub basxml: bool,
}

/// ABAP's initial value for a type of `length_bytes` (UTF-16, so a character
/// is two), as SAP's libraries hand it to a caller reading a parameter or field
/// nobody filled (spec ABI-25) or an output it did not request (PRO-8a),
/// measured: NUMC, DATE and TIME are zeros, a fixed RAW is that many zero
/// bytes, CHAR is blanks, and a STRING or XSTRING is empty.
pub fn initial_value(ty: RfcType, length_bytes: usize) -> erpl_proto_wire::types::RfcValue {
    use erpl_proto_wire::types::RfcValue;
    match ty {
        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => RfcValue::Int(0),
        RfcType::Float => RfcValue::Float(0.0),
        RfcType::Byte => RfcValue::Bytes(vec![0; length_bytes]),
        RfcType::XString => RfcValue::Bytes(Vec::new()),
        RfcType::Bcd | RfcType::DecFloat16 | RfcType::DecFloat34 => RfcValue::Text("0".into()),
        RfcType::String => RfcValue::Text(String::new()),
        RfcType::Numc => RfcValue::Text("0".repeat(length_bytes / 2)),
        RfcType::Date => RfcValue::Text("00000000".into()),
        RfcType::Time => RfcValue::Text("000000".into()),
        // Zero ticks, which reads as empty text, not as a date (spec VAL-8).
        RfcType::Utclong => RfcValue::Text(String::new()),
        // Fixed-width text is blank-padded to its declared width, which is
        // what the same field decoded from an image would hold.
        _ => RfcValue::Text(" ".repeat(length_bytes / 2)),
    }
}

#[cfg(test)]
mod initial_value_tests {
    use super::*;
    use erpl_proto_wire::types::RfcValue;

    /// An initial UTCLONG is zero ticks, which ABAP renders as empty text; it
    /// was eight blanks, a value its decoder never produces.
    #[test]
    fn an_initial_utclong_is_empty_text() {
        assert_eq!(initial_value(RfcType::Utclong, 8), RfcValue::Text(String::new()));
        assert_eq!(initial_value(RfcType::Char, 8), RfcValue::Text("    ".into()));
    }
}

impl FunctionMeta {
    pub fn parameter(&self, name: &str) -> Option<&ParameterMeta> {
        self.parameters
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    /// Names of every parameter the server can return, which is what a caller
    /// wanting "everything" should pass as `RequestedOutput`.
    pub fn output_names(&self) -> Vec<&str> {
        self.parameters
            .iter()
            .filter(|p| p.direction.is_output())
            .map(|p| p.name.as_str())
            .collect()
    }

    /// Pads a value to the width the interface declares.
    ///
    /// ABAP compares fixed-width character fields including their blanks, so an
    /// unpadded value is not merely untidy — the server rejects the record.
    pub fn pad_value(&self, parameter: &str, value: &str) -> String {
        match self.parameter(parameter) {
            Some(meta) if meta.ty.is_fixed_width_text() => {
                let width = meta.length_chars();
                if value.chars().count() >= width {
                    value.to_string()
                } else {
                    format!("{value:<width$}")
                }
            }
            _ => value.to_string(),
        }
    }
}

// -- row decoding ----------------------------------------------------------

/// Character offsets within a `PARAMS` row (spec META-2).
const NAME_CHARS: core::ops::Range<usize> = 1..31;
const REF_TYPE_CHARS: core::ops::Range<usize> = 31..61;
const REF_FIELD_CHARS: core::ops::Range<usize> = 61..91;
const TYPE_CHAR: usize = 91;
/// Byte offset of the declared length.
const LENGTH_OFFSET: usize = 192;
/// Smallest row we can decode: through the length field.
const MIN_ROW_LEN: usize = LENGTH_OFFSET + 4;

/// Decodes one `PARAMS` row.
///
/// Returns `None` for a row too short to interpret rather than panicking on a
/// slice: rows come from the network.
pub fn decode_param_row(row: &[u8]) -> Option<ParameterMeta> {
    if row.len() < MIN_ROW_LEN {
        return None;
    }

    let ch = |i: usize| -> char {
        let u = u16::from_le_bytes([row[i * 2], row[i * 2 + 1]]);
        char::from_u32(u as u32).unwrap_or('\u{fffd}')
    };
    let text = |range: core::ops::Range<usize>| -> String {
        range.map(ch).collect::<String>().trim_end().to_string()
    };

    Some(ParameterMeta {
        name: text(NAME_CHARS),
        direction: Direction::from_code(ch(0)),
        ty: RfcType::from_code(ch(TYPE_CHAR)),
        // Spec META-2: little-endian here, unlike the big-endian lengths used
        // by the framing layers.
        length_bytes: u32::from_le_bytes([
            row[LENGTH_OFFSET],
            row[LENGTH_OFFSET + 1],
            row[LENGTH_OFFSET + 2],
            row[LENGTH_OFFSET + 3],
        ]),
        ref_type: text(REF_TYPE_CHARS),
        ref_field: text(REF_FIELD_CHARS),
    })
}

/// Builds a [`FunctionMeta`] from a `RFC_GET_FUNCTION_INTERFACE` reply.
///
/// Shared by the blocking and async drivers.
pub(crate) fn function_meta_from_result(
    name: &str,
    result: &crate::client::CallResult,
) -> Result<FunctionMeta> {
    let mut parameters = Vec::new();
    if let Some(table) = result.table("PARAMS") {
        for (i, row) in table.rows()?.iter().enumerate() {
            match decode_param_row(row) {
                Some(meta) => parameters.push(meta),
                None => {
                    return Err(crate::Error::UnexpectedRecord {
                        during: "describe",
                        got: format!(
                            "PARAMS row {i} of {} is too short to decode ({} bytes)",
                            table.rows.len(),
                            row.len()
                        ),
                    })
                }
            }
        }
    }
    // Spec BXML-10. Absent means classic: a server that does not answer the
    // attribute must not have basXML inferred for it.
    let basxml = result
        .params
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("REMOTE_BASXML_SUPPORTED"))
        .is_some_and(|(_, v)| v.trim() == "X");

    Ok(FunctionMeta {
        name: name.to_string(),
        parameters,
        basxml,
    })
}

/// Name of the metadata function and the width its `FUNCNAME` expects.
pub(crate) const METADATA_FUNCTION: &str = "RFC_GET_FUNCTION_INTERFACE";

/// What a metadata call asks for, in the order the reference asks for it.
///
/// `PARAMS` alone would be enough to describe the interface;
/// `REMOTE_BASXML_SUPPORTED` is what says how to serialize calls to it
/// (spec BXML-10). The other three are requested because the reference
/// requests them, so the message we send matches the one the captures record.
pub(crate) const METADATA_OUTPUTS: &[&str] = &[
    "REMOTE_BASXML_SUPPORTED",
    "REMOTE_CALL",
    "UPDATE_TASK",
    "PARAMS",
    "RESUMABLE_EXCEPTIONS",
];
pub(crate) const FUNCNAME_WIDTH: usize = 30;

impl crate::client::Connection {
    /// Fetches a function's interface, using the per-connection cache.
    ///
    /// Spec META-6: an interface cannot change within a session, so the first
    /// call pays the round trip and later ones do not.
    pub fn describe(&mut self, function: &str) -> Result<std::sync::Arc<FunctionMeta>> {
        let key = function.to_ascii_uppercase();
        if let Some(cached) = self.meta.get_function(&key) {
            return Ok(cached);
        }

        let funcname = format!("{key:<FUNCNAME_WIDTH$}");
        let result = self.call(METADATA_FUNCTION, &[("FUNCNAME", &funcname)], METADATA_OUTPUTS)?;

        let meta = std::sync::Arc::new(function_meta_from_result(&key, &result)?);
        self.meta.put_function(key, meta.clone());
        Ok(meta)
    }
}
