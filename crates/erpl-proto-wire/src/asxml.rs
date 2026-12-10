//! The typed tree behind an asXML document, and its basXML value rules.
//!
//! See `docs/spec/17-basxml.md` (BXML-7).
//!
//! # Why this is not `deep::DeepNode`
//!
//! `deep.rs` already carries a tree for the `0x3c05` section, and basXML is the
//! same asXML document in another encoding, so reusing that tree was the
//! obvious move. It does not work: `DeepNode::Leaf` holds an [`RfcValue`], and
//! `RfcValue::Text` covers CHAR, NUMC, STRING, DATE *and* TIME alike. basXML
//! renders a date as `2026-08-13`, a time as `12:34:56` and a fixed RAW field
//! at its full declared width — none of which can be recovered from `Text`.
//! Widening `DeepNode` would break the published shape that `invoke_with_deep`
//! takes, so the typed tree lives here instead and the two share what is
//! genuinely common: the traversal, and `deep::mangle_name`.
//!
//! What is *not* shared is the leaf, deliberately. Classic asXML base64-encodes
//! an XSTRING; basXML puts the raw bytes in a `B` token that does not chunk. A
//! renderer abstracted over both would be a shared walk whose every leaf
//! dispatches to divergent code, carrying no rule of its own.

use crate::basxml::Content;
use crate::deep::DeepElement;
use crate::types::{RfcType, RfcValue};
use core::fmt;

/// A scalar together with the dictionary facts needed to render it.
///
/// `length_bytes` is the *declared* width, which only fixed-length binary
/// actually needs — a RAW field is written at full width including its zeros
/// (BXML-7), unlike every other initial value.
#[derive(Debug, Clone, PartialEq)]
pub struct TypedLeaf {
    pub value: RfcValue,
    pub ty: RfcType,
    pub decimals: u32,
    pub length_bytes: u32,
}

/// One node of an asXML document.
///
/// **Member order is semantic**, as in `deep.rs`: asXML reads a structure's
/// components by position, so `Structure` members must be in DDIC order.
#[derive(Debug, Clone, PartialEq)]
pub enum Node {
    Leaf(TypedLeaf),
    Structure(Vec<(String, Node)>),
    Table(Vec<Node>),
}

/// A named top-level parameter.
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub node: Node,
}

#[derive(Debug, Clone, PartialEq)]
pub enum AsxmlError {
    /// A type whose basXML rendering no capture has pinned down.
    ///
    /// Refused rather than guessed: a wrong numeric rendering is a wrong
    /// *value* delivered to ABAP, which no test on our side would catch.
    Unevidenced { ty: RfcType },
    /// The value's shape does not match the type it is declared with.
    Mismatch { ty: RfcType, got: &'static str },
}

impl fmt::Display for AsxmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AsxmlError::Unevidenced { ty } => write!(
                f,
                "no capture pins how basXML renders {ty:?}; see the open questions in docs/spec/17-basxml.md"
            ),
            AsxmlError::Mismatch { ty, got } => {
                write!(f, "a {ty:?} cannot be rendered from a {got} value")
            }
        }
    }
}

impl core::error::Error for AsxmlError {}

/// Writes a decimal with exactly `decimals` fractional digits.
///
/// A packed decimal carries its digits and its sign and nothing about where
/// the point goes (spec VAL-6); the scale lives in the DDIC element. The
/// reference writes the point in, so `RODPS_REPL_ODP_FETCH_XML`'s `I_POINTER`
/// -- a nine-decimal element -- goes out as `0.000000000`, not `0`. Sent
/// unscaled, ABAP answers `RUNT_INTERNAL_ERROR`: a short dump inside the
/// callee, naming neither the parameter nor the cause.
///
/// Padding only, never rounding. A value that already carries *more*
/// fractional digits than the element declares is left alone: truncating it
/// here would silently change a number, and the 31-digit decimals this
/// library round-trips exactly are the reason to be careful about that.
/// Done on the string, for the same reason -- no float ever holds them.
fn pad_scale(value: &str, decimals: usize) -> String {
    if decimals == 0 {
        return value.to_string();
    }
    let (sign, digits) = match value.strip_prefix('-') {
        Some(rest) => ("-", rest),
        None => ("", value),
    };
    let (int, frac) = match digits.split_once('.') {
        Some((i, f)) => (i, f),
        None => (digits, ""),
    };
    if frac.len() >= decimals {
        return value.to_string();
    }
    let padding = "0".repeat(decimals - frac.len());
    format!("{sign}{int}.{frac}{padding}")
}

/// Significant digits a FLOAT is written with (BXML-7).
const FLOAT_SIGNIFICANT_DIGITS: usize = 32;

/// Renders one scalar as the content of its element (spec BXML-7).
pub fn render_leaf(leaf: &TypedLeaf) -> Result<Content, AsxmlError> {
    let ty = leaf.ty;
    match ty {
        // Text: trailing blanks are not sent, and nothing but blanks is an
        // empty element rather than a run of them.
        RfcType::Char | RfcType::Numc | RfcType::String => {
            let text = as_text(&leaf.value, ty)?;
            let trimmed = text.trim_end_matches(' ');
            Ok(if trimmed.is_empty() {
                Content::Empty
            } else {
                Content::Text(trimmed.to_string())
            })
        }
        RfcType::Date => Ok(Content::Text(render_date(&as_text(&leaf.value, ty)?)?)),
        RfcType::Time => Ok(Content::Text(render_time(&as_text(&leaf.value, ty)?)?)),
        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => match &leaf.value {
            RfcValue::Int(n) => Ok(Content::Text(n.to_string())),
            // An integer that arrived as text is still an integer; refusing it
            // would make the mapper stricter than the classic path, which
            // accepts both.
            RfcValue::Text(t) if t.trim().is_empty() => Ok(Content::Text("0".into())),
            RfcValue::Text(t) => Ok(Content::Text(t.trim().to_string())),
            _ => Err(AsxmlError::Mismatch { ty, got: shape(&leaf.value) }),
        },
        RfcType::Float => match &leaf.value {
            RfcValue::Float(v) => Ok(Content::Text(render_float(*v)?)),
            RfcValue::Int(n) => Ok(Content::Text(render_float(*n as f64)?)),
            _ => Err(AsxmlError::Mismatch { ty, got: shape(&leaf.value) }),
        },
        // Fixed-length binary is the one initial value written out in full:
        // RAW(3) unset is three zero bytes, not an empty element.
        RfcType::Byte => {
            let bytes = as_bytes(&leaf.value, ty)?;
            let mut out = bytes.to_vec();
            out.resize(leaf.length_bytes as usize, 0);
            Ok(Content::Bytes(out))
        }
        // XSTRING has no width to pad to, so an empty one is an empty element.
        RfcType::XString => {
            let bytes = as_bytes(&leaf.value, ty)?;
            Ok(if bytes.is_empty() {
                Content::Empty
            } else {
                Content::Bytes(bytes.to_vec())
            })
        }
        // Packed decimals and both DECFLOATs are plain signed decimal text at
        // their declared scale (BXML-12). DECFLOAT16's trailing zero is part
        // of the value in decimal arithmetic and must not be normalised away.
        RfcType::Bcd | RfcType::DecFloat16 | RfcType::DecFloat34 => {
            let text = as_text(&leaf.value, ty)?;
            let trimmed = text.trim();
            let value = if trimmed.is_empty() { "0" } else { trimmed };
            Ok(Content::Text(pad_scale(value, leaf.decimals as usize)))
        }
        // ISO 8601 here, not ABAP's own rendering that the rest of this
        // library uses (BXML-12).
        RfcType::Utclong => {
            let text = as_text(&leaf.value, ty)?;
            Ok(Content::Text(render_utclong(text.trim())?))
        }
        RfcType::Unknown(_) => Err(AsxmlError::Unevidenced { ty }),
        RfcType::Structure | RfcType::DeepStructure | RfcType::Table => {
            Err(AsxmlError::Mismatch { ty, got: "structured" })
        }
    }
}


/// Whether a fixed-width value is unset.
///
/// A DATE or TIME field arrives unset in more than one shape: empty after
/// trimming, all ASCII zeros, or all NUL — the last from a zero-filled row
/// image, which is how a caller naturally builds a row it has not populated.
/// Treating any of them as initial is what the classic path effectively does;
/// rejecting NULs made a perfectly ordinary empty row unsendable.
fn is_initial_fixed(text: &str) -> bool {
    text.is_empty() || text.bytes().all(|b| b == b'0' || b == 0 || b == b' ')
}

/// `YYYYMMDD` becomes `YYYY-MM-DD`; an unset date is `0000-00-00`, written out
/// rather than left empty.
///
/// A value already in the separated form is passed through, because a caller
/// holding a `datetime` naturally produces it. Anything else is an error: a
/// malformed date that quietly became `0000-00-00` would deliver a wrong value
/// to ABAP with nothing on either side to notice.
fn render_date(text: &str) -> Result<String, AsxmlError> {
    let text = text.trim();
    if is_initial_fixed(text) {
        return Ok("0000-00-00".into());
    }
    if text.len() == 8 && text.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(format!("{}-{}-{}", &text[0..4], &text[4..6], &text[6..8]));
    }
    if text.len() == 10 && separated_like(text, b'-', [4, 7]) {
        return Ok(text.to_string());
    }
    Err(AsxmlError::Mismatch { ty: RfcType::Date, got: "a date in neither YYYYMMDD nor YYYY-MM-DD form" })
}

/// `HHMMSS` becomes `HH:MM:SS`; an unset time is `00:00:00`.
fn render_time(text: &str) -> Result<String, AsxmlError> {
    let text = text.trim();
    if is_initial_fixed(text) {
        return Ok("00:00:00".into());
    }
    if text.len() == 6 && text.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(format!("{}:{}:{}", &text[0..2], &text[2..4], &text[4..6]));
    }
    if text.len() == 8 && separated_like(text, b':', [2, 5]) {
        return Ok(text.to_string());
    }
    Err(AsxmlError::Mismatch { ty: RfcType::Time, got: "a time in neither HHMMSS nor HH:MM:SS form" })
}

/// Whether `text` is ASCII digits with `sep` at exactly the given byte offsets.
fn separated_like(text: &str, sep: u8, at: [usize; 2]) -> bool {
    text.bytes().enumerate().all(|(i, b)| {
        if at.contains(&i) {
            b == sep
        } else {
            b.is_ascii_digit()
        }
    })
}

/// A FLOAT is the double's own value at 32 significant digits, with trailing
/// zeros and a bare decimal point removed (spec BXML-11).
///
/// That is why `3.14159` travels as `3.1415899999999998826183400524314`: the
/// text is the binary double written out, not the literal the caller typed.
/// Zero falls out of the same rule as `0`.
///
/// The decimal exponent comes from Rust's scientific formatting rather than
/// from `log10().floor()`, which is a digit out for exact powers of ten and
/// would silently shift the significant-digit count.
fn render_float(value: f64) -> Result<String, AsxmlError> {
    // No capture carries a non-finite float and asXML has no obvious form for
    // one. Rendering it as `0` would hand ABAP a wrong number quietly.
    if !value.is_finite() {
        return Err(AsxmlError::Unevidenced { ty: RfcType::Float });
    }
    if value == 0.0 {
        return Ok("0".into());
    }
    let scientific = format!("{value:.*e}", FLOAT_SIGNIFICANT_DIGITS - 1);
    let Some((_, exponent)) = scientific.rsplit_once('e') else {
        return Err(AsxmlError::Unevidenced { ty: RfcType::Float });
    };
    let Ok(exponent) = exponent.parse::<i32>() else {
        return Err(AsxmlError::Unevidenced { ty: RfcType::Float });
    };
    // Plain decimal can hold 32 significant digits only while the value has no
    // more than 32 integer digits. Past that the reference may switch to an
    // exponent form, and no capture says which -- so refuse rather than emit
    // the 300-digit integer expansion that fixed formatting would produce.
    let decimals = (FLOAT_SIGNIFICANT_DIGITS as i32 - 1) - exponent;
    if decimals < 0 {
        return Err(AsxmlError::Unevidenced { ty: RfcType::Float });
    }
    let rendered = format!("{value:.*}", decimals as usize);
    let trimmed = if rendered.contains('.') {
        rendered.trim_end_matches('0').trim_end_matches('.')
    } else {
        &rendered
    };
    Ok(trimmed.to_string())
}


/// What a *request* names each table row (spec BXML-13).
///
/// A reply names rows after the line type instead, which is why decoding must
/// not look for this name.
pub const REQUEST_ROW_ELEMENT: &str = "item";

/// Builds the document a request sends from its typed parameters.
///
/// Only the parameters given are emitted: a request carries what the caller
/// set and nothing else (spec BXML-12), so an absent parameter must be absent
/// from `params` rather than present with an initial value.
pub fn to_document(params: &[Param]) -> Result<crate::basxml::Document, AsxmlError> {
    let mut elements = Vec::with_capacity(params.len());
    for param in params {
        elements.push(to_element(&param.name, &param.node)?);
    }
    Ok(crate::basxml::Document {
        abap_version: "1.0".to_string(),
        params: elements,
    })
}

fn to_element(name: &str, node: &Node) -> Result<crate::basxml::Element, AsxmlError> {
    use crate::basxml::Element;
    Ok(match node {
        Node::Leaf(leaf) => match render_leaf(leaf)? {
            Content::Text(text) => Element::text(name, &text),
            Content::Bytes(bytes) => Element::bytes(name, bytes),
            Content::Empty => Element::empty(name),
            // `render_leaf` never produces children; a structured type is
            // rejected there rather than reaching this point.
            Content::Elements(_) => return Err(AsxmlError::Mismatch { ty: leaf.ty, got: "structured" }),
        },
        // Members in DDIC order, every one present even when initial (BXML-7).
        Node::Structure(members) => {
            let mut children = Vec::with_capacity(members.len());
            for (member, node) in members {
                children.push(to_element(member, node)?);
            }
            Element::structure(name, children)
        }
        Node::Table(rows) => {
            let mut items = Vec::with_capacity(rows.len());
            for row in rows {
                items.push(to_element(REQUEST_ROW_ELEMENT, row)?);
            }
            Element::table(name, items)
        }
    })
}

/// A reply element as the classic deep section would have delivered it
/// (spec BXML-14).
///
/// A deep structure, or a table outside the TABLES position, travels in the
/// `0x3c05` section classically (spec DEEP-1, DEEP-7) and every consumer reads
/// it as a [`DeepElement`] tree. In basXML the same parameter is an ordinary
/// document element, so it is converted structurally -- no layout needed --
/// into the tree the section parser would have built from the same values:
///
/// - rows are named `item` (spec DEEP-4), where ABAP's basXML writer names
///   them after the line type (BXML-13); the `asxhint:lines` attribute is what
///   says an element is a table, since a structure holding structures has
///   children with children too;
/// - binary is base64 (spec DEEP-2), where a `B` token holds raw bytes;
/// - names are unmangled, as `deep::parse_tree` unmangles them.
pub fn deep_element(element: &crate::basxml::Element) -> DeepElement {
    let is_table = element
        .attrs
        .iter()
        .any(|attr| attr.name == "lines" && attr.ns == crate::basxml::Ns::Hint);
    let (text, children) = match &element.content {
        Content::Empty => (String::new(), Vec::new()),
        Content::Text(text) => (text.clone(), Vec::new()),
        Content::Bytes(bytes) => (wrapped_base64(bytes), Vec::new()),
        Content::Elements(kids) => (
            String::new(),
            kids.iter()
                .map(|kid| {
                    let mut converted = deep_element(kid);
                    if is_table {
                        converted.name = REQUEST_ROW_ELEMENT.to_string();
                    }
                    converted
                })
                .collect(),
        ),
    };
    DeepElement {
        name: crate::deep::demangle_name(&element.name),
        text,
        children,
    }
}

/// Base64 as ABAP's classic writer lays it out: lines of 76 characters
/// separated by `\n`, no trailing newline (BXML-14).
///
/// Measured on `BICS_PROV_GET_DESIGN_TIME_INFO`'s `DEFAULT_VIEW_DEFINITION`,
/// a 15 850-byte XSTRING: the deep section carries it wrapped, the basXML
/// reply as one `B` token. A consumer that compares the two trees sees the
/// wrapping, so it is reproduced rather than normalised away.
const CLASSIC_BASE64_LINE: usize = 76;

fn wrapped_base64(bytes: &[u8]) -> String {
    let flat = crate::deep::base64_encode(bytes);
    let mut out = String::with_capacity(flat.len() + flat.len() / CLASSIC_BASE64_LINE);
    for (i, chunk) in flat.as_bytes().chunks(CLASSIC_BASE64_LINE).enumerate() {
        if i > 0 {
            out.push('\n');
        }
        // Base64 is ASCII, so a byte chunk is a character chunk.
        out.push_str(core::str::from_utf8(chunk).unwrap_or_default());
    }
    out
}

/// `YYYY-MM-DD HH:MM:SS.fffffff` becomes `YYYY-MM-DDTHH:MM:SS.fffffffZ`.
///
/// The rest of this library carries a UTCLONG in ABAP's own rendering (spec
/// VAL-8), which is the form `utclong::render` produces and callers see.
/// basXML uses ISO 8601 (BXML-12), so the two must be bridged here rather than
/// leaking a second time format into the value layer.
fn render_utclong(text: &str) -> Result<String, AsxmlError> {
    if text.is_empty() {
        // An initial UTCLONG is the empty string everywhere else in this
        // library, and no capture shows one inside a basXML document.
        return Err(AsxmlError::Unevidenced { ty: RfcType::Utclong });
    }
    if text.ends_with('Z') && text.contains('T') {
        return Ok(text.to_string());
    }
    let Some((date, time)) = text.split_once(' ') else {
        return Err(AsxmlError::Mismatch {
            ty: RfcType::Utclong,
            got: "a timestamp without a date/time separator",
        });
    };
    Ok(format!("{date}T{time}Z"))
}

/// The inverse of [`render_utclong`].
fn parse_utclong(text: &str) -> Result<String, AsxmlError> {
    let trimmed = text.trim();
    let body = trimmed.strip_suffix('Z').unwrap_or(trimmed);
    Ok(match body.split_once('T') {
        Some((date, time)) => format!("{date} {time}"),
        None => body.to_string(),
    })
}

/// Reads one element's content back into a typed value (spec BXML-7, BXML-13).
///
/// The reply is written by ABAP rather than by the client library, and differs
/// from the request in ways that matter here: a float arrives in exponent form,
/// and an initial fixed-width `RAW` arrives as an empty element rather than as
/// its width in zero bytes (BXML-13). Both are accepted.
pub fn parse_leaf(content: &Content, ty: RfcType, length_bytes: u32) -> Result<RfcValue, AsxmlError> {
    let text = match content {
        Content::Text(t) => t.as_str(),
        Content::Empty => "",
        Content::Bytes(b) => {
            return match ty {
                RfcType::Byte | RfcType::XString => Ok(RfcValue::Bytes(b.clone())),
                _ => Err(AsxmlError::Mismatch { ty, got: "bytes" }),
            }
        }
        Content::Elements(_) => return Err(AsxmlError::Mismatch { ty, got: "structured" }),
    };
    match ty {
        RfcType::Char | RfcType::Numc | RfcType::String => Ok(RfcValue::Text(text.to_string())),
        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => {
            if text.trim().is_empty() {
                return Ok(RfcValue::Int(0));
            }
            text.trim()
                .parse::<i64>()
                .map(RfcValue::Int)
                .map_err(|_| AsxmlError::Mismatch { ty, got: "text that is not an integer" })
        }
        // Exponent form appears only in replies, and `f64::from_str` reads it.
        RfcType::Float => {
            if text.trim().is_empty() {
                return Ok(RfcValue::Float(0.0));
            }
            text.trim()
                .parse::<f64>()
                .map(RfcValue::Float)
                .map_err(|_| AsxmlError::Mismatch { ty, got: "text that is not a float" })
        }
        RfcType::Bcd | RfcType::DecFloat16 | RfcType::DecFloat34 => {
            Ok(RfcValue::Text(if text.trim().is_empty() { "0".into() } else { text.trim().to_string() }))
        }
        RfcType::Utclong => Ok(RfcValue::Text(parse_utclong(text)?)),
        RfcType::Date => Ok(RfcValue::Text(text.trim().replace('-', ""))),
        RfcType::Time => Ok(RfcValue::Text(text.trim().replace(':', ""))),
        // An initial RAW arrives empty in a reply though it is sent at full
        // width; restoring the width keeps a caller's view identical to the
        // classic path.
        RfcType::Byte => {
            let mut bytes = Vec::new();
            bytes.resize(length_bytes as usize, 0);
            Ok(RfcValue::Bytes(bytes))
        }
        RfcType::XString => Ok(RfcValue::Bytes(Vec::new())),
        RfcType::Structure | RfcType::DeepStructure | RfcType::Table | RfcType::Unknown(_) => {
            Err(AsxmlError::Mismatch { ty, got: "structured" })
        }
    }
}

fn as_text(value: &RfcValue, ty: RfcType) -> Result<String, AsxmlError> {
    match value {
        RfcValue::Text(t) => Ok(t.clone()),
        RfcValue::Int(n) => Ok(n.to_string()),
        _ => Err(AsxmlError::Mismatch { ty, got: shape(value) }),
    }
}

fn as_bytes<'a>(value: &'a RfcValue, ty: RfcType) -> Result<&'a [u8], AsxmlError> {
    match value {
        RfcValue::Bytes(b) => Ok(b),
        _ => Err(AsxmlError::Mismatch { ty, got: shape(value) }),
    }
}

fn shape(value: &RfcValue) -> &'static str {
    match value {
        RfcValue::Text(_) => "text",
        RfcValue::Int(_) => "integer",
        RfcValue::Float(_) => "float",
        RfcValue::Bytes(_) => "bytes",
        RfcValue::Undecoded { .. } => "undecoded",
    }
}
