//! Deep values — structures carrying a `STRING`, `XSTRING` or nested table.
//!
//! See `docs/spec/16-deep.md`. A deep structure is not a flat image: it
//! travels as UTF-8 XML in its own bracketed section, and never as a
//! `ParameterValue`.

use crate::types::{RfcType, RfcValue};

/// One element of a deep section's XML.
///
/// Exposed because the section is not always two levels deep: a table type's
/// description (spec DEEP-5) nests `item` / `FIELDS` / `item`, and flattening
/// it to fields and rows loses exactly the part that matters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepElement {
    pub name: String,
    pub text: String,
    pub children: Vec<DeepElement>,
}

impl DeepElement {
    /// The text of the first child with this name, unescaped.
    pub fn child_text(&self, name: &str) -> Option<&str> {
        self.children
            .iter()
            .find(|child| child.name == name)
            .map(|child| child.text.as_str())
    }

    /// The first child with this name.
    pub fn child(&self, name: &str) -> Option<&DeepElement> {
        self.children.iter().find(|child| child.name == name)
    }
}

/// One deep value: a parameter name, its fields as text, and — when the
/// parameter is a table rather than a structure — its rows.
///
/// Fields stay as text because the XML says nothing about their types — the
/// DDIC layout does, and it lives a layer up. Typing them here would mean
/// guessing from their spelling.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DeepValue {
    pub name: String,
    pub fields: Vec<(String, String)>,
    /// Rows, each a list of fields, for a deep table (spec DEEP-4).
    pub rows: Vec<Vec<(String, String)>>,
}

/// One node of a deep value being sent (spec DEEP-10).
///
/// The tree is recursive because the data is: a deep table's row may carry a
/// nested structure, whose members must be sent *expanded* — ABAP's asXML
/// receiver rejects an empty structure element with message 209, while an
/// empty nested *table* element is fine.
///
/// **Member order is semantic.** asXML reads a structure's components by
/// position, not by name, so `Structure` members must be given — and are
/// emitted — in DDIC component order.
#[derive(Debug, Clone, PartialEq)]
pub enum DeepNode {
    /// A scalar value, written as text (spec DEEP-2).
    Leaf(RfcValue),
    /// A structure: ordered `(member name, node)` pairs.
    Structure(Vec<(String, DeepNode)>),
    /// A table: one node per row. A `Leaf` row writes its value bare inside
    /// `<item>`, because a scalar row's one field has no name (spec STR-8).
    Table(Vec<DeepNode>),
}

impl Default for DeepNode {
    fn default() -> Self {
        DeepNode::Structure(Vec::new())
    }
}

/// A deep value being sent, with its members already typed.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DeepInput {
    pub name: String,
    pub node: DeepNode,
}

impl DeepInput {
    /// A deep structure of flat fields, in DDIC component order.
    pub fn structure(name: impl Into<String>, fields: Vec<(String, RfcValue)>) -> Self {
        DeepInput {
            name: name.into(),
            node: DeepNode::Structure(
                fields
                    .into_iter()
                    .map(|(field, value)| (field, DeepNode::Leaf(value)))
                    .collect(),
            ),
        }
    }

    /// A deep table of flat rows (spec DEEP-4/DEEP-7).
    ///
    /// A row whose single field is unnamed is a scalar row and becomes a bare
    /// `Leaf` (spec STR-8).
    pub fn table(name: impl Into<String>, rows: Vec<Vec<(String, RfcValue)>>) -> Self {
        DeepInput {
            name: name.into(),
            node: DeepNode::Table(
                rows.into_iter()
                    .map(|row| match row.as_slice() {
                        [(field, value)] if field.is_empty() => DeepNode::Leaf(value.clone()),
                        _ => DeepNode::Structure(
                            row.into_iter()
                                .map(|(field, value)| (field, DeepNode::Leaf(value)))
                                .collect(),
                        ),
                    })
                    .collect(),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeepError {
    /// A tag opened and never closed, or closed without opening.
    Malformed { at: usize },
    /// A closing tag naming a different element than the one open.
    Mismatched { opened: String, closed: String },
    /// Base64 that is not valid, in a field declared as binary.
    BadBase64 { field: String },
}

impl core::fmt::Display for DeepError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DeepError::Malformed { at } => write!(f, "malformed deep XML at byte {at}"),
            DeepError::Mismatched { opened, closed } => {
                write!(f, "deep XML closed <{closed}> while <{opened}> was open")
            }
            DeepError::BadBase64 { field } => {
                write!(f, "field {field} is not valid base64")
            }
        }
    }
}

/// Serialises deep parameters into the section's XML.
///
/// Spec DEEP-2: an `XSTRING` is base64 and everything else is text. The
/// escaping is numeric (`&#60;`) rather than named (`&lt;`) because that is
/// what the reference implementation emits, and a server that echoes a value
/// back byte for byte makes the difference visible.
pub fn encode(inputs: &[DeepInput]) -> String {
    fn write_value(value: &RfcValue, out: &mut String) {
        match value {
            RfcValue::Bytes(bytes) => out.push_str(&base64_encode(bytes)),
            RfcValue::Text(text) => escape_into(text, out),
            RfcValue::Int(i) => out.push_str(&i.to_string()),
            RfcValue::Float(x) => out.push_str(&x.to_string()),
            RfcValue::Undecoded { bytes, .. } => out.push_str(&base64_encode(bytes)),
        }
    }

    fn write_node(node: &DeepNode, out: &mut String) {
        match node {
            DeepNode::Leaf(value) => write_value(value, out),
            // Spec DEEP-10: a structure is its members, expanded, in the
            // order given — asXML reads components by position. An *empty*
            // structure element is a deserialization failure (message 209).
            DeepNode::Structure(members) => {
                for (name, child) in members {
                    let name = mangle_name(name);
                    out.push('<');
                    out.push_str(&name);
                    out.push('>');
                    write_node(child, out);
                    out.push_str("</");
                    out.push_str(&name);
                    out.push('>');
                }
            }
            // Spec DEEP-4: a row is an `<item>`, which is what the reference
            // implementation emits and what a reply uses. An empty table is
            // an empty element, which — unlike an empty structure — the
            // receiver accepts.
            //
            // A scalar row (spec STR-8) is a `Leaf`, whose value sits bare
            // inside the row element: an empty element name would be invalid
            // XML, and ABAP answers PARAMETER_CONVERSION_ERROR.
            DeepNode::Table(rows) => {
                for row in rows {
                    out.push_str("<item>");
                    write_node(row, out);
                    out.push_str("</item>");
                }
            }
        }
    }

    let mut out = String::new();
    for input in inputs {
        let name = mangle_name(&input.name);
        out.push('<');
        out.push_str(&name);
        out.push('>');
        write_node(&input.node, &mut out);
        out.push_str("</");
        out.push_str(&name);
        out.push('>');
    }
    out
}

/// Escapes a DDIC name into a valid XML element name, the way ABAP's asXML
/// writer does: a character that may not appear at that position of an XML
/// name becomes `_--` plus two uppercase hex digits per UTF-8 byte.
///
/// *Evidence:* the reference's `BICS_PROV_SET_STATE` (`captures/qc-nwrfc2`)
/// carries the field `0DAT_DATE` of `BICS_PROV_PROPERTIES` as
/// `_--30DAT_DATE` — `0x30` is `'0'`, which no XML element name may start
/// with. Sending the name raw is invalid XML, and ABAP rejects the whole
/// document as message 209 without naming the element.
pub fn mangle_name(name: &str) -> String {
    let clean = name.char_indices().all(|(i, c)| xml_name_char(c, i == 0));
    if clean {
        return name.to_string();
    }
    let mut out = String::with_capacity(name.len() + 8);
    for (i, c) in name.chars().enumerate() {
        if xml_name_char(c, i == 0) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for byte in c.encode_utf8(&mut buf).bytes() {
                out.push_str("_--");
                out.push_str(&format!("{byte:02X}"));
            }
        }
    }
    out
}

/// Reverses [`mangle_name`]: every `_--XX` becomes the byte `0xXX`. A
/// sequence that is not two hex digits is kept verbatim, so a name that
/// legitimately contains `_--` is not corrupted beyond what the writer side
/// would have done to it.
pub fn demangle_name(name: &str) -> String {
    if !name.contains("_--") {
        return name.to_string();
    }
    let bytes = name.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = bytes[i..].starts_with(b"_--")
            .then(|| bytes.get(i + 3..i + 5))
            .flatten()
            .and_then(|hex| u8::from_str_radix(core::str::from_utf8(hex).ok()?, 16).ok());
        match escaped {
            Some(byte) => {
                out.push(byte);
                i += 5;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| name.to_string())
}

/// Whether `c` may appear in an XML element name, at the start or after it.
fn xml_name_char(c: char, start: bool) -> bool {
    match c {
        'A'..='Z' | 'a'..='z' | '_' => true,
        '0'..='9' | '.' | '-' => !start,
        _ => false,
    }
}

/// Parses a deep section into its element tree.
///
/// The section's content arrives split across several fields at arbitrary
/// points — `<ECHOSTRUCT>` in one and the rest in the next — so this parses a
/// concatenated buffer rather than one field at a time.
pub fn parse_tree(xml: &str) -> Result<Vec<DeepElement>, DeepError> {
    let bytes = xml.as_bytes();
    let mut stack: Vec<DeepElement> = Vec::new();
    let mut roots: Vec<DeepElement> = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            if let Some(top) = stack.last_mut() {
                top.text.push_str(&xml[start..i]);
            }
            continue;
        }
        let end = bytes[i..]
            .iter()
            .position(|&b| b == b'>')
            .map(|p| i + p)
            .ok_or(DeepError::Malformed { at: i })?;
        let tag = &xml[i + 1..end];
        i = end + 1;

        match tag.strip_prefix('/') {
            Some(name) => {
                let mut done = stack.pop().ok_or(DeepError::Malformed { at: i })?;
                if done.name != name {
                    return Err(DeepError::Mismatched {
                        opened: done.name,
                        closed: name.to_string(),
                    });
                }
                done.text = unescape(&done.text);
                // Reverse the writer's name escaping, so a field like
                // `0DAT_DATE` matches its DDIC layout again.
                done.name = demangle_name(&done.name);
                match stack.last_mut() {
                    Some(parent) => parent.children.push(done),
                    None => roots.push(done),
                }
            }
            None => stack.push(DeepElement {
                name: tag.to_string(),
                text: String::new(),
                children: Vec::new(),
            }),
        }
    }

    if !stack.is_empty() {
        return Err(DeepError::Malformed { at: bytes.len() });
    }
    Ok(roots)
}

/// Parses a deep section into its values, flattened to fields and rows.
///
/// Spec DEEP-4: a row is a child that has children of its own, and a field is
/// one that does not. That distinguishes `<ET_DATA><item>...` from
/// `<ECHOSTRUCT><I>42</I>` without hard-coding the row element's name, which
/// nothing observed guarantees is always `item`.
pub fn parse(xml: &str) -> Result<Vec<DeepValue>, DeepError> {
    Ok(parse_tree(xml)?.iter().map(flatten).collect())
}

/// Flattens one root of the tree to fields and rows.
///
/// The one rule for telling a field from a row, shared by the section parser
/// and the basXML reply decoder (spec BXML-14) so `CallResult::deep` does not
/// depend on which encoding answered.
pub fn flatten(root: &DeepElement) -> DeepValue {
    fn leaves(element: &DeepElement) -> Vec<(String, String)> {
        if element.children.is_empty() {
            return vec![(String::new(), element.text.clone())];
        }
        element
            .children
            .iter()
            .map(|child| (child.name.clone(), child.text.clone()))
            .collect()
    }

    // A row is a child with children of its own, or one named `item`: a
    // table of a scalar has `<item>1</item>`, with the value bare because the
    // row's single field has no name (spec STR-8).
    let (rows, fields): (Vec<&DeepElement>, Vec<&DeepElement>) = root
        .children
        .iter()
        .partition(|child| !child.children.is_empty() || child.name == "item");
    DeepValue {
        name: root.name.clone(),
        fields: fields
            .into_iter()
            .map(|child| (child.name.clone(), child.text.clone()))
            .collect(),
        rows: rows.into_iter().map(leaves).collect(),
    }
}

/// Types a parsed field by the DDIC type its layout declares.
///
/// Spec DEEP-2: the XML carries text for everything, so an `XSTRING` field is
/// base64 that has to be decoded and an integer is digits. Without the type
/// there is no way to tell one from the other.
pub fn typed(field: &str, text: &str, ty: RfcType) -> Result<RfcValue, DeepError> {
    Ok(match ty {
        RfcType::XString | RfcType::Byte => {
            RfcValue::Bytes(base64_decode(text).ok_or_else(|| DeepError::BadBase64 {
                field: field.to_string(),
            })?)
        }
        RfcType::Int1 | RfcType::Int2 | RfcType::Int4 | RfcType::Int8 => text
            .trim()
            .parse::<i64>()
            .map(RfcValue::Int)
            .unwrap_or_else(|_| RfcValue::Text(text.to_string())),
        RfcType::Float => text
            .trim()
            .parse::<f64>()
            .map(RfcValue::Float)
            .unwrap_or_else(|_| RfcValue::Text(text.to_string())),
        _ => RfcValue::Text(text.to_string()),
    })
}

fn escape_into(text: &str, out: &mut String) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&#60;"),
            '>' => out.push_str("&#62;"),
            '&' => out.push_str("&#38;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
}

/// Reverses the escaping. Named references are accepted as well as numeric
/// ones: we emit numeric because the reference implementation does, but
/// nothing says a server must.
fn unescape(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let tail = &rest[amp..];
        match tail.find(';') {
            Some(semi) => {
                let entity = &tail[1..semi];
                let decoded = match entity {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => entity
                        .strip_prefix('#')
                        .and_then(|digits| match digits.strip_prefix('x') {
                            Some(hex) => u32::from_str_radix(hex, 16).ok(),
                            None => digits.parse::<u32>().ok(),
                        })
                        .and_then(char::from_u32),
                };
                match decoded {
                    Some(c) => out.push(c),
                    // Not a reference we recognise: kept verbatim rather than
                    // dropped, so a value never silently loses characters.
                    None => out.push_str(&tail[..=semi]),
                }
                rest = &tail[semi + 1..];
            }
            None => {
                out.push_str(tail);
                return out;
            }
        }
    }
    out.push_str(rest);
    out
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 as the deep section carries binary (spec DEEP-2). Public so a basXML
/// reply's `B` token can be carried the same way (spec BXML-14).
pub fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0;
    // Symbols seen in the current four-character group, and whether padding has
    // started. Both are needed to reject input rather than quietly truncate it:
    // an XSTRING that decodes to *something* from malformed base64 is data the
    // caller cannot tell from the real thing.
    let mut group = 0usize;
    let mut padded = 0usize;
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                // Padding closes the group; nothing but padding may follow.
                padded += 1;
                group += 1;
                if padded > 2 || group > 4 {
                    return None;
                }
                continue;
            }
            // Whitespace may be used to wrap long values.
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            _ => return None,
        };
        if padded > 0 {
            return None;
        }
        group = (group + 1) % 4;
        acc = (acc << 6) | value as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // A trailing group of one symbol encodes no byte at all, so it is not a
    // short value but a malformed one.
    if padded == 0 && group == 1 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec DEEP-2, from `captures/nwrfc-deep2`: this is byte for byte what
    /// the reference implementation sends for the same values.
    #[test]
    fn encodes_the_captured_call_verbatim() {
        let xml = encode(&[DeepInput::structure(
            "IMPORTSTRUCT",
            vec![
                ("I".into(), RfcValue::Int(-7)),
                ("C".into(), RfcValue::Text("AB".into())),
                ("STR".into(), RfcValue::Text("strasse <&> ok".into())),
                ("XSTR".into(), RfcValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])),
            ],
        )]);
        assert_eq!(
            xml,
            "<IMPORTSTRUCT><I>-7</I><C>AB</C><STR>strasse &#60;&#38;&#62; ok</STR>\
             <XSTR>3q2+7w==</XSTR></IMPORTSTRUCT>"
        );
    }

    #[test]
    fn parses_the_captured_reply() {
        let value = parse(
            "<ECHOSTRUCT><I>-7</I><C>AB</C><STR>strasse &#60;&#38;&#62; ok</STR>\
             <XSTR>3q2+7w==</XSTR></ECHOSTRUCT>",
        )
        .expect("parse");
        assert_eq!(value.len(), 1);
        assert_eq!(value[0].name, "ECHOSTRUCT");
        assert_eq!(value[0].fields[2], ("STR".into(), "strasse <&> ok".into()));
        assert_eq!(
            typed("XSTR", &value[0].fields[3].1, RfcType::XString).unwrap(),
            RfcValue::Bytes(vec![0xde, 0xad, 0xbe, 0xef])
        );
        assert_eq!(
            typed("I", &value[0].fields[0].1, RfcType::Int4).unwrap(),
            RfcValue::Int(-7)
        );
    }

    /// An empty field is a field, not a missing one: `<XSTR></XSTR>` is how an
    /// empty XSTRING arrives.
    #[test]
    fn keeps_empty_fields() {
        let value = parse("<S><A></A><B>x</B></S>").expect("parse");
        assert_eq!(
            value[0].fields,
            vec![("A".into(), String::new()), ("B".into(), "x".into())]
        );
        assert!(value[0].rows.is_empty());
    }

    /// Spec DEEP-4, from `captures/fuzz-nwrfc`: rows go out as `<item>`, byte
    /// for byte what the reference implementation sends for the same values.
    #[test]
    fn encodes_a_deep_table_as_items() {
        let xml = encode(&[DeepInput::table(
            "IMPORT_TAB",
            vec![
                vec![
                    ("I".into(), RfcValue::Int(1)),
                    ("C".into(), RfcValue::Text("AA".into())),
                    ("STR".into(), RfcValue::Text("a".into())),
                    ("XSTR".into(), RfcValue::Bytes(Vec::new())),
                ],
                vec![
                    ("I".into(), RfcValue::Int(2)),
                    ("C".into(), RfcValue::Text("BB".into())),
                    ("STR".into(), RfcValue::Text("b".into())),
                    ("XSTR".into(), RfcValue::Bytes(Vec::new())),
                ],
            ],
        )]);
        assert_eq!(
            xml,
            "<IMPORT_TAB><item><I>1</I><C>AA</C><STR>a</STR><XSTR></XSTR></item>\
             <item><I>2</I><C>BB</C><STR>b</STR><XSTR></XSTR></item></IMPORT_TAB>"
        );
        assert_eq!(parse(&xml).unwrap()[0].rows.len(), 2);
    }

    /// Spec DEEP-4: RFC_READ_TABLE's reply carries a deep *table*, whose rows
    /// nest one level further. Read as fields it desynchronised the parser and
    /// failed the whole call.
    #[test]
    fn parses_a_deep_table_as_rows() {
        let value = parse("<ET_DATA><item><WA>one</WA></item><item><WA>two</WA></item></ET_DATA>")
            .expect("parse");
        assert_eq!(value[0].name, "ET_DATA");
        assert!(value[0].fields.is_empty());
        assert_eq!(
            value[0].rows,
            vec![
                vec![("WA".to_string(), "one".to_string())],
                vec![("WA".to_string(), "two".to_string())],
            ]
        );
    }

    /// Spec STR-8, from `captures/fuzz-nwrfc`: a table of a scalar puts the
    /// value bare inside the row, because the row's one field has no name.
    #[test]
    fn a_table_of_scalars_writes_bare_rows() {
        let xml = encode(&[DeepInput::table(
            "IT_INT8",
            vec![
                vec![(String::new(), RfcValue::Int(1))],
                vec![(String::new(), RfcValue::Int(9223372036854775807))],
            ],
        )]);
        assert_eq!(
            xml,
            "<IT_INT8><item>1</item><item>9223372036854775807</item></IT_INT8>"
        );
        let back = parse(&xml).expect("parse");
        assert_eq!(back[0].rows.len(), 2);
        assert_eq!(back[0].rows[0], vec![(String::new(), "1".to_string())]);
    }

    /// Spec DEEP-10: a nested structure inside a row goes out *expanded* —
    /// an empty structure element is what ABAP rejects with message 209 —
    /// while a nested empty table is an empty element, which is accepted.
    #[test]
    fn expands_a_nested_structure_inside_a_row() {
        let xml = encode(&[DeepInput {
            name: "I_TH_STATES".into(),
            node: DeepNode::Table(vec![DeepNode::Structure(vec![
                ("ID".into(), DeepNode::Leaf(RfcValue::Int(7))),
                (
                    "RESULT_SET_SORTING".into(),
                    DeepNode::Structure(vec![
                        ("TYPE".into(), DeepNode::Leaf(RfcValue::Text("T".into()))),
                        ("DIRECTION".into(), DeepNode::Leaf(RfcValue::Text("A".into()))),
                        ("ATTRIBUTE_ID".into(), DeepNode::Leaf(RfcValue::Int(0))),
                        (
                            "PREDEFINED_MEMBERS_ORDER".into(),
                            DeepNode::Table(Vec::new()),
                        ),
                    ]),
                ),
                ("ATTRIBUTES".into(), DeepNode::Table(Vec::new())),
            ])]),
        }]);
        assert_eq!(
            xml,
            "<I_TH_STATES><item><ID>7</ID><RESULT_SET_SORTING><TYPE>T</TYPE>\
             <DIRECTION>A</DIRECTION><ATTRIBUTE_ID>0</ATTRIBUTE_ID>\
             <PREDEFINED_MEMBERS_ORDER></PREDEFINED_MEMBERS_ORDER>\
             </RESULT_SET_SORTING><ATTRIBUTES></ATTRIBUTES></item></I_TH_STATES>"
        );
    }

    /// Spec DEEP-10, from `captures/qc-nwrfc2`: the reference sends the
    /// field `0DAT_DATE` as `_--30DAT_DATE` — `0x30` is `'0'`, which no XML
    /// name may start with. Raw, the document is invalid XML and ABAP
    /// answers message 209 without naming the element.
    #[test]
    fn mangles_names_that_are_not_valid_xml() {
        assert_eq!(mangle_name("0DAT_DATE"), "_--30DAT_DATE");
        assert_eq!(mangle_name("READ_CHILD_KIDS"), "READ_CHILD_KIDS");
        assert_eq!(mangle_name("/BIC/ZFIELD"), "_--2FBIC_--2FZFIELD");
        for name in ["0DAT_DATE", "/BIC/ZFIELD", "PLAIN", "A0.B-C"] {
            assert_eq!(demangle_name(&mangle_name(name)), name, "round trip of {name:?}");
        }
        let xml = encode(&[DeepInput::structure(
            "S",
            vec![("0DAT_DATE".into(), RfcValue::Text("2026-08-13".into()))],
        )]);
        assert_eq!(xml, "<S><_--30DAT_DATE>2026-08-13</_--30DAT_DATE></S>");
        let back = parse(&xml).expect("parse");
        assert_eq!(back[0].fields[0], ("0DAT_DATE".into(), "2026-08-13".into()));
    }

    /// An empty deep table is a table with no rows, not a malformed section.
    #[test]
    fn parses_an_empty_deep_table() {
        let value = parse("<LINES_DESCR></LINES_DESCR>").expect("parse");
        assert_eq!(value[0].name, "LINES_DESCR");
        assert!(value[0].fields.is_empty() && value[0].rows.is_empty());
    }

    #[test]
    fn round_trips_text_that_needs_escaping() {
        for text in ["<&>", "a\"b'c", "straße 東京", "", "&#60;"] {
            let xml = encode(&[DeepInput::structure(
                "S",
                vec![("F".into(), RfcValue::Text(text.into()))],
            )]);
            let back = parse(&xml).expect("parse");
            assert_eq!(back[0].fields[0].1, text, "round trip of {text:?}");
        }
    }

    /// Desync must not be papered over: a mismatched tag means the section was
    /// read wrongly, and the fields after it belong to something else.
    #[test]
    fn rejects_mismatched_tags() {
        assert!(parse("<S><A>x</B></S>").is_err());
        assert!(parse("<S><A>x</A>").is_err());
        assert!(parse("<S><A>x</A></S></S>").is_err());
        assert!(parse("<S><A>x</A>").is_err());
    }

    #[test]
    fn base64_round_trips() {
        for bytes in [
            vec![],
            vec![0],
            vec![0xde, 0xad],
            vec![0xde, 0xad, 0xbe],
            vec![0xde, 0xad, 0xbe, 0xef],
            (0u8..=255).collect(),
        ] {
            let text = base64_encode(&bytes);
            assert_eq!(base64_decode(&text).as_deref(), Some(&bytes[..]));
        }
        assert_eq!(base64_decode("3q2+7w=="), Some(vec![0xde, 0xad, 0xbe, 0xef]));
        assert!(base64_decode("not base64!").is_none());
        // Malformed input is refused rather than half-decoded.
        assert!(base64_decode("A").is_none(), "a lone symbol encodes nothing");
        assert!(base64_decode("3q2+7w==junk").is_none(), "trailing garbage");
        assert!(base64_decode("3q2+7w===").is_none(), "over-padded");
        assert_eq!(base64_decode("3q2+7w"), Some(vec![0xde, 0xad, 0xbe, 0xef]));
    }
}
