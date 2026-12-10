//! basXML: SAP's tokenized binary asXML serialization.
//!
//! See `docs/spec/17-basxml.md`. This is the "fast serialization" the SDK
//! enables with `RfcEnableBASXML` and the reference library chooses on its own
//! for BICS calls (spec DEEP-9). On the wire it travels as raw deflate inside
//! a `0x4002` field, framed by `0x4000` (version `01 01`) and `0x4004`
//! (empty); this module handles the inflated token stream, and
//! `compress::inflate_raw` / `compress::deflate_stored` handle the deflate
//! layer.
//!
//! The format is a token encoding of the same asXML document the classic
//! `0x3c05` XML section carries: parameters as elements under
//! `asx:abap/asx:values`, tables as repeated `item` elements with an
//! `asxhint:lines` attribute, structures expanded into their components.
//! Element and attribute names live in a string table filled in first-use
//! order, which makes the encoding fully deterministic: the reference library
//! produced byte-identical payloads for seven repeats of the same call, and
//! `render` reproduces every captured payload from its parsed form byte for
//! byte.

use core::fmt;

/// Payload of the `0x4000` field that opens a basXML section (BXML-1).
pub const FIELD_VERSION: [u8; 2] = [0x01, 0x01];

/// The asXML namespace, bound to prefix `asx` (BXML-4).
pub const ASX_URI: &str = "http://www.sap.com/abapxml";
/// The hint namespace, bound to prefix `asxhint`; carries `lines` (BXML-7).
pub const HINT_URI: &str = "http://www.sap.com/abapxml/hint";

/// `T` chunks carry at most this many bytes; longer text continues in the
/// next `T` token (BXML-6). `B` tokens are not chunked.
const TEXT_CHUNK: usize = 16384;

/// String ids 0 and 1 are never defined by `+`; 1 acts as "no namespace".
const FIRST_STRING_ID: u32 = 2;
/// Namespace ids likewise start at 2, with 1 meaning "none".
const FIRST_NS_ID: u32 = 2;
const NS_NONE_ID: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasxmlError {
    /// The payload does not start with `BXML`.
    BadMagic,
    /// The token stream ended mid-token.
    Truncated,
    /// A length or id whose leading byte is not a valid UTF-8-style prefix.
    BadVarint { offset: usize },
    /// Text that is not UTF-8 after chunk reassembly.
    BadUtf8 { offset: usize },
    /// A token byte the grammar does not contain: a desync, so fail hard.
    UnknownToken { token: u8, offset: usize },
    /// A reference to a string or namespace id never defined.
    UndefinedId { id: u32, offset: usize },
    /// A namespace URI other than the two asXML ones.
    UnknownNamespace { uri: String },
    /// Structurally impossible sequences: text after children, `A` without
    /// `@`, `>` with nothing open, trailing bytes after the root closes.
    Malformed { reason: &'static str, offset: usize },
    /// The document parses but is not `asx:abap[version]/asx:values/...`.
    BadProlog { reason: &'static str },
    /// A hostile-input bound was hit: nesting depth, or total materialized
    /// bytes far beyond what the input's size can legitimately produce.
    LimitExceeded { what: &'static str, offset: usize },
}

impl fmt::Display for BasxmlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BasxmlError::BadMagic => write!(f, "payload does not start with BXML"),
            BasxmlError::Truncated => write!(f, "token stream ended mid-token"),
            BasxmlError::BadVarint { offset } => write!(f, "invalid varint at {offset}"),
            BasxmlError::BadUtf8 { offset } => write!(f, "invalid UTF-8 in value at {offset}"),
            BasxmlError::UnknownToken { token, offset } => {
                write!(f, "unknown token {token:#04x} at {offset}")
            }
            BasxmlError::UndefinedId { id, offset } => {
                write!(f, "undefined string/namespace id {id} at {offset}")
            }
            BasxmlError::UnknownNamespace { uri } => write!(f, "unknown namespace {uri}"),
            BasxmlError::Malformed { reason, offset } => {
                write!(f, "malformed token stream at {offset}: {reason}")
            }
            BasxmlError::BadProlog { reason } => write!(f, "unexpected document shape: {reason}"),
            BasxmlError::LimitExceeded { what, offset } => {
                write!(f, "resource limit exceeded at {offset}: {what}")
            }
        }
    }
}

impl core::error::Error for BasxmlError {}

/// The namespace of an element or attribute.
///
/// Only the two asXML namespaces exist in the format; parameters and
/// structure components are unqualified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ns {
    None,
    Asx,
    Hint,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attr {
    pub name: String,
    pub ns: Ns,
    pub value: String,
}

/// What an element holds: nothing, one text value, one binary value, or child
/// elements. The captures show no mixed content (BXML-5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    Empty,
    Text(String),
    Bytes(Vec<u8>),
    Elements(Vec<Element>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    pub name: String,
    pub ns: Ns,
    pub attrs: Vec<Attr>,
    pub content: Content,
}

impl Element {
    /// A leaf with a text value.
    pub fn text(name: &str, value: &str) -> Self {
        Self {
            name: name.to_string(),
            ns: Ns::None,
            attrs: Vec::new(),
            content: if value.is_empty() {
                Content::Empty
            } else {
                Content::Text(value.to_string())
            },
        }
    }

    /// A leaf with a binary value (HEX and XSTRING fields).
    pub fn bytes(name: &str, value: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            ns: Ns::None,
            attrs: Vec::new(),
            content: if value.is_empty() {
                Content::Empty
            } else {
                Content::Bytes(value)
            },
        }
    }

    /// An empty leaf: a field at its initial value.
    pub fn empty(name: &str) -> Self {
        Self {
            name: name.to_string(),
            ns: Ns::None,
            attrs: Vec::new(),
            content: Content::Empty,
        }
    }

    /// A structure: children in DDIC component order.
    pub fn structure(name: &str, children: Vec<Element>) -> Self {
        Self {
            name: name.to_string(),
            ns: Ns::None,
            attrs: Vec::new(),
            content: if children.is_empty() {
                Content::Empty
            } else {
                Content::Elements(children)
            },
        }
    }

    /// A table: `asxhint:lines` plus one `item` element per row.
    pub fn table(name: &str, rows: Vec<Element>) -> Self {
        Self {
            name: name.to_string(),
            ns: Ns::None,
            attrs: vec![Attr {
                name: "lines".to_string(),
                ns: Ns::Hint,
                value: rows.len().to_string(),
            }],
            content: if rows.is_empty() {
                Content::Empty
            } else {
                Content::Elements(rows)
            },
        }
    }
}

/// A parsed basXML document: the parameters under `asx:values`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The `version` attribute of `asx:abap`; `"1.0"` in every capture.
    pub abap_version: String,
    pub params: Vec<Element>,
}

// ---------------------------------------------------------------------------
// Parsing

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, BasxmlError> {
        let b = *self.data.get(self.pos).ok_or(BasxmlError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    /// Reads a UTF-8-style varint: lengths and ids are encoded exactly as a
    /// UTF-8 code point would be (BXML-3).
    fn varint(&mut self) -> Result<u32, BasxmlError> {
        let offset = self.pos;
        let b0 = self.byte()? as u32;
        let (extra, mut value) = match b0 {
            0x00..=0x7f => (0, b0),
            0xc0..=0xdf => (1, b0 & 0x1f),
            0xe0..=0xef => (2, b0 & 0x0f),
            0xf0..=0xf7 => (3, b0 & 0x07),
            _ => return Err(BasxmlError::BadVarint { offset }),
        };
        for _ in 0..extra {
            let b = self.byte()? as u32;
            if b & 0xc0 != 0x80 {
                return Err(BasxmlError::BadVarint { offset });
            }
            value = (value << 6) | (b & 0x3f);
        }
        // Only shortest forms are valid: the reference never emits overlong
        // encodings, and accepting them would let one value have several
        // spellings — a canonicalisation hole in a format we re-encode
        // byte-exactly.
        const MIN: [u32; 4] = [0, 0x80, 0x800, 0x10000];
        if value < MIN[extra] {
            return Err(BasxmlError::BadVarint { offset });
        }
        Ok(value)
    }

    /// A varint-length-prefixed byte string.
    fn bytes(&mut self) -> Result<&'a [u8], BasxmlError> {
        let len = self.varint()? as usize;
        let end = self.pos.checked_add(len).ok_or(BasxmlError::Truncated)?;
        let v = self.data.get(self.pos..end).ok_or(BasxmlError::Truncated)?;
        self.pos = end;
        Ok(v)
    }

    fn string(&mut self) -> Result<String, BasxmlError> {
        let offset = self.pos;
        let raw = self.bytes()?;
        String::from_utf8(raw.to_vec()).map_err(|_| BasxmlError::BadUtf8 { offset })
    }
}

/// An element still being built; its value bytes stay raw until it closes,
/// because a chunked text value may split inside a UTF-8 sequence.
struct Open {
    name: String,
    ns: Ns,
    attrs: Vec<Attr>,
    text: Vec<u8>,
    binary: Vec<u8>,
    text_offset: usize,
    children: Vec<Element>,
}

impl Open {
    fn close(self) -> Result<Element, BasxmlError> {
        let content = match (
            self.text.is_empty(),
            self.binary.is_empty(),
            self.children.is_empty(),
        ) {
            (true, true, true) => Content::Empty,
            (false, true, true) => Content::Text(
                String::from_utf8(self.text).map_err(|_| BasxmlError::BadUtf8 {
                    offset: self.text_offset,
                })?,
            ),
            (true, false, true) => Content::Bytes(self.binary),
            (true, true, false) => Content::Elements(self.children),
            _ => {
                return Err(BasxmlError::Malformed {
                    reason: "element mixes text, binary and children",
                    offset: self.text_offset,
                })
            }
        };
        Ok(Element {
            name: self.name,
            ns: self.ns,
            attrs: self.attrs,
            content,
        })
    }
}

/// Parses an inflated basXML payload into its document.
///
/// The tree is owned, not borrowed: a zero-copy variant was considered and
/// rejected without being built. BENCHMARKS.md records that the borrowed-Row
/// work on the table path measured 27.7 ms in isolation and moved nothing
/// end-to-end, and basXML is on no hot path at all — nothing in the client
/// sends or receives it by default.
pub fn parse(payload: &[u8]) -> Result<Document, BasxmlError> {
    let root = parse_root(payload)?;
    // The prolog shape is fixed in every observed payload, request and reply
    // alike; anything else is a document we have never seen and must not
    // silently misread.
    if root.name != "abap" || root.ns != Ns::Asx {
        return Err(BasxmlError::BadProlog {
            reason: "root is not asx:abap",
        });
    }
    let abap_version = root
        .attrs
        .iter()
        .find(|a| a.name == "version" && a.ns == Ns::None)
        .map(|a| a.value.clone())
        .ok_or(BasxmlError::BadProlog {
            reason: "asx:abap has no version attribute",
        })?;
    let Content::Elements(mut kids) = root.content else {
        return Err(BasxmlError::BadProlog {
            reason: "asx:abap has no children",
        });
    };
    if kids.len() != 1 || kids[0].name != "values" || kids[0].ns != Ns::Asx {
        return Err(BasxmlError::BadProlog {
            reason: "asx:abap does not contain exactly asx:values",
        });
    }
    let params = match kids.remove(0).content {
        Content::Elements(params) => params,
        Content::Empty => Vec::new(),
        _ => {
            return Err(BasxmlError::BadProlog {
                reason: "asx:values holds a value instead of parameters",
            })
        }
    };
    Ok(Document {
        abap_version,
        params,
    })
}

/// Parses the token stream to the root element, without prolog expectations.
fn parse_root(payload: &[u8]) -> Result<Element, BasxmlError> {
    let mut r = Reader {
        data: payload,
        pos: 0,
    };
    if payload.len() < 4 || &payload[..4] != b"BXML" {
        return Err(BasxmlError::BadMagic);
    }
    r.pos = 4;

    // String ids count up from 2 in definition order; index 0 of the vec is
    // id 2. Namespace ids do the same.
    let mut strings: Vec<String> = Vec::new();
    let mut namespaces: Vec<Ns> = Vec::new();
    let mut stack: Vec<Open> = Vec::new();
    let mut root: Option<Element> = None;
    let mut pending_attr: Option<(String, Ns)> = None;

    let lookup_string = |strings: &[String], id: u32, offset: usize| -> Result<String, BasxmlError> {
        if id < FIRST_STRING_ID {
            return Err(BasxmlError::UndefinedId { id, offset });
        }
        strings
            .get((id - FIRST_STRING_ID) as usize)
            .cloned()
            .ok_or(BasxmlError::UndefinedId { id, offset })
    };
    let lookup_ns = |namespaces: &[Ns], id: u32, offset: usize| -> Result<Ns, BasxmlError> {
        if id == NS_NONE_ID {
            return Ok(Ns::None);
        }
        if id < FIRST_NS_ID {
            return Err(BasxmlError::UndefinedId { id, offset });
        }
        namespaces
            .get((id - FIRST_NS_ID) as usize)
            .copied()
            .ok_or(BasxmlError::UndefinedId { id, offset })
    };

    // The input is untrusted post-inflate data, so both dimensions an
    // attacker controls are bounded. Depth: the corpus never exceeds 5; 128
    // allows any plausible DDIC nesting. Bytes: every name reference clones
    // table content, so a few bytes of input can materialize a large string —
    // legitimate documents stay under ~12x (a long component name against a
    // 3-byte reference), and the budget allows a generous multiple of that
    // before concluding the stream is hostile.
    const MAX_DEPTH: usize = 128;
    let mut budget = payload.len().saturating_mul(32).saturating_add(4096);
    let mut charge = |bytes: usize, offset: usize| -> Result<(), BasxmlError> {
        budget = budget.checked_sub(bytes).ok_or(BasxmlError::LimitExceeded {
            what: "materialized bytes beyond any legitimate expansion of this input",
            offset,
        })?;
        Ok(())
    };

    while r.pos < payload.len() {
        let offset = r.pos;
        let token = r.byte()?;
        if root.is_some() {
            return Err(BasxmlError::Malformed {
                reason: "tokens after the root element closed",
                offset,
            });
        }
        // `@` must be answered by `A` before anything else, second `@`
        // included — the first name would be silently dropped otherwise.
        if pending_attr.is_some() && token != b'A' {
            return Err(BasxmlError::Malformed {
                reason: "attribute name not followed by its value",
                offset,
            });
        }
        match token {
            // `?`: processing instruction. VER and ENC open every payload;
            // their values are not needed to decode (the encoding is fixed
            // utf-8), but the tokens must still parse.
            b'?' => {
                let _name = r.string()?;
                let _value = r.string()?;
            }
            // `+`: define the next string id.
            b'+' => {
                strings.push(r.string()?);
            }
            // `:`: declare a namespace (prefix id, uri id) and assign the
            // next namespace id.
            b':' => {
                let _prefix = lookup_string(&strings, r.varint()?, offset)?;
                let uri = lookup_string(&strings, r.varint()?, offset)?;
                namespaces.push(match uri.as_str() {
                    ASX_URI => Ns::Asx,
                    HINT_URI => Ns::Hint,
                    _ => return Err(BasxmlError::UnknownNamespace { uri }),
                });
            }
            // `*`: takes one namespace id. Emitted once per document, for the
            // hint namespace, right after its declaration; its effect is not
            // observable in any capture (BXML-8). Validate the operand and
            // move on.
            b'*' => {
                lookup_ns(&namespaces, r.varint()?, offset)?;
            }
            // `<`: open an element (name id, namespace id).
            b'<' => {
                let name = lookup_string(&strings, r.varint()?, offset)?;
                let ns = lookup_ns(&namespaces, r.varint()?, offset)?;
                if stack.len() >= MAX_DEPTH {
                    return Err(BasxmlError::LimitExceeded {
                        what: "element nesting depth",
                        offset,
                    });
                }
                charge(name.len(), offset)?;
                stack.push(Open {
                    name,
                    ns,
                    attrs: Vec::new(),
                    text: Vec::new(),
                    binary: Vec::new(),
                    text_offset: offset,
                    children: Vec::new(),
                });
            }
            // `@` + `A`: one attribute, name then value.
            b'@' => {
                let name = lookup_string(&strings, r.varint()?, offset)?;
                let ns = lookup_ns(&namespaces, r.varint()?, offset)?;
                charge(name.len(), offset)?;
                pending_attr = Some((name, ns));
            }
            b'A' => {
                let (name, ns) = pending_attr.take().ok_or(BasxmlError::Malformed {
                    reason: "attribute value without a name",
                    offset,
                })?;
                let value = r.string()?;
                let open = stack.last_mut().ok_or(BasxmlError::Malformed {
                    reason: "attribute outside any element",
                    offset,
                })?;
                open.attrs.push(Attr { name, ns, value });
            }
            // `T`: a text chunk; consecutive chunks concatenate (BXML-6).
            b'T' => {
                let chunk = r.bytes()?;
                // The rules the reference observably follows: chunks carry
                // 1..=16384 bytes, and a continuation only ever follows a
                // full chunk (an exactly-16384-byte value is a single `T`).
                // Anything else would decode fine but re-encode differently,
                // and a stream that normalizes on round-trip is a stream we
                // misunderstood — fail instead.
                if chunk.is_empty() || chunk.len() > TEXT_CHUNK {
                    return Err(BasxmlError::Malformed {
                        reason: "text chunk outside 1..=16384 bytes",
                        offset,
                    });
                }
                let open = stack.last_mut().ok_or(BasxmlError::Malformed {
                    reason: "text outside any element",
                    offset,
                })?;
                if !open.text.is_empty() && open.text.len() % TEXT_CHUNK != 0 {
                    return Err(BasxmlError::Malformed {
                        reason: "text continuation after a partial chunk",
                        offset,
                    });
                }
                open.text.extend_from_slice(chunk);
            }
            // `B`: a binary value; never chunked (BXML-6), so at most one.
            b'B' => {
                let chunk = r.bytes()?;
                let open = stack.last_mut().ok_or(BasxmlError::Malformed {
                    reason: "binary outside any element",
                    offset,
                })?;
                if !open.binary.is_empty() {
                    return Err(BasxmlError::Malformed {
                        reason: "second binary token in one element",
                        offset,
                    });
                }
                open.binary.extend_from_slice(chunk);
            }
            // `>`: close the innermost element.
            b'>' => {
                let open = stack.pop().ok_or(BasxmlError::Malformed {
                    reason: "close with nothing open",
                    offset,
                })?;
                let element = open.close()?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(element),
                    None => root = Some(element),
                }
            }
            token => return Err(BasxmlError::UnknownToken { token, offset }),
        }
    }
    root.ok_or(BasxmlError::Truncated)
}

// ---------------------------------------------------------------------------
// Rendering

struct Writer {
    out: Vec<u8>,
    /// Name -> string id, filled in first-use order starting at 2.
    strings: std::collections::HashMap<String, u32>,
    next_string: u32,
    next_ns: u32,
}

impl Writer {
    fn varint(&mut self, value: u32) {
        match value {
            0..=0x7f => self.out.push(value as u8),
            0x80..=0x7ff => {
                self.out.push(0xc0 | (value >> 6) as u8);
                self.out.push(0x80 | (value & 0x3f) as u8);
            }
            0x800..=0xffff => {
                self.out.push(0xe0 | (value >> 12) as u8);
                self.out.push(0x80 | ((value >> 6) & 0x3f) as u8);
                self.out.push(0x80 | (value & 0x3f) as u8);
            }
            _ => {
                self.out.push(0xf0 | (value >> 18) as u8);
                self.out.push(0x80 | ((value >> 12) & 0x3f) as u8);
                self.out.push(0x80 | ((value >> 6) & 0x3f) as u8);
                self.out.push(0x80 | (value & 0x3f) as u8);
            }
        }
    }

    fn prefixed(&mut self, token: u8, value: &[u8]) {
        self.out.push(token);
        self.varint(value.len() as u32);
        self.out.extend_from_slice(value);
    }

    /// Returns `name`'s string id, defining it with `+` on first use.
    fn string_id(&mut self, name: &str) -> u32 {
        if let Some(&id) = self.strings.get(name) {
            return id;
        }
        let escaped = escape_reserved_name(name);
        self.prefixed(b'+', escaped.as_bytes());
        let id = self.next_string;
        self.strings.insert(name.to_string(), id);
        self.next_string += 1;
        id
    }

    fn ns_id(&self, ns: Ns) -> u32 {
        // Namespace ids are fixed by the prolog: asx is declared first (2),
        // asxhint second (3).
        match ns {
            Ns::None => NS_NONE_ID,
            Ns::Asx => FIRST_NS_ID,
            Ns::Hint => FIRST_NS_ID + 1,
        }
    }

    /// Defines prefix and uri strings and declares the namespace.
    fn declare_ns(&mut self, prefix: &str, uri: &str) {
        let prefix_id = self.string_id(prefix);
        let uri_id = self.string_id(uri);
        self.out.push(b':');
        self.varint(prefix_id);
        self.varint(uri_id);
        self.next_ns += 1;
    }

    fn element(&mut self, e: &Element) {
        let name_id = self.string_id(&e.name);
        self.out.push(b'<');
        self.varint(name_id);
        let ns = self.ns_id(e.ns);
        self.varint(ns);
        for attr in &e.attrs {
            let attr_id = self.string_id(&attr.name);
            self.out.push(b'@');
            self.varint(attr_id);
            let ns = self.ns_id(attr.ns);
            self.varint(ns);
            self.prefixed(b'A', attr.value.as_bytes());
        }
        match &e.content {
            Content::Empty => {}
            Content::Text(t) => {
                // Chunk boundaries fall every TEXT_CHUNK bytes regardless of
                // character boundaries; the decoder reassembles bytes before
                // UTF-8 conversion, and the reference splits by byte count.
                for chunk in t.as_bytes().chunks(TEXT_CHUNK) {
                    self.prefixed(b'T', chunk);
                }
            }
            Content::Bytes(b) => self.prefixed(b'B', b),
            Content::Elements(kids) => {
                for kid in kids {
                    self.element(kid);
                }
            }
        }
        self.out.push(b'>');
    }
}

/// Renders a document to the inflated basXML byte form.
///
/// The output is canonical: parsing any captured payload and rendering the
/// result reproduces the capture byte for byte, and rendering a document
/// built from known parameter values reproduces what the reference library
/// sent for those values.
/// Escapes an ABAP name that XML reserves.
///
/// XML forbids any name beginning with `xml`, in any case, and asXML escapes
/// such a name by inserting a hyphen after the first character:
/// `XML_FORMAT` goes on the wire as `X-ML_FORMAT`.
///
/// `RODPS_REPL_ODP_FETCH_XML` has one -- `XML_FORMAT`, the row of
/// `IT_SUPPORTED_XML_FORMATS`. Sent unescaped, the whole call comes back as
/// `RUNT_INTERNAL_ERROR`: a short dump inside the callee that names neither
/// the field nor the reason, and the same call succeeds on the classic
/// encoding, so nothing points at the name.
fn escape_reserved_name(name: &str) -> String {
    let mut chars = name.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return name.to_string(),
    };
    if name.len() >= 3 && name[..3].eq_ignore_ascii_case("xml") {
        format!("{first}-{}", &name[first.len_utf8()..])
    } else {
        name.to_string()
    }
}

/// Reverses [`escape_reserved_name`] for a name read off the wire.
pub fn unescape_reserved_name(name: &str) -> String {
    let mut chars = name.chars();
    let first = match chars.next() {
        Some(c) => c,
        None => return name.to_string(),
    };
    let rest = &name[first.len_utf8()..];
    if let Some(tail) = rest.strip_prefix('-') {
        let rejoined = format!("{first}{tail}");
        if rejoined.len() >= 3 && rejoined[..3].eq_ignore_ascii_case("xml") {
            return rejoined;
        }
    }
    name.to_string()
}

pub fn render(doc: &Document) -> Vec<u8> {
    let mut w = Writer {
        // Pre-sized from a structural estimate: reallocation during the walk
        // measurably dominates an encode of a table-heavy document.
        out: Vec::with_capacity(estimate(doc)),
        strings: std::collections::HashMap::new(),
        next_string: FIRST_STRING_ID,
        next_ns: FIRST_NS_ID,
    };
    w.out.extend_from_slice(b"BXML");
    w.prefixed(b'?', b"VER");
    // The '?' token carries name and value back to back; reuse `prefixed`
    // for the value half.
    w.varint(3);
    w.out.extend_from_slice(b"0.7");
    w.prefixed(b'?', b"ENC");
    w.varint(5);
    w.out.extend_from_slice(b"utf-8");

    w.declare_ns("asx", ASX_URI);
    let abap_id = w.string_id("abap");
    w.out.push(b'<');
    w.varint(abap_id);
    w.varint(FIRST_NS_ID);
    let version_id = w.string_id("version");
    w.out.push(b'@');
    w.varint(version_id);
    w.varint(NS_NONE_ID);
    w.prefixed(b'A', doc.abap_version.as_bytes());
    w.declare_ns("asxhint", HINT_URI);
    // `*` on the hint namespace: emitted by the reference on every document;
    // meaning unobserved (BXML-8), reproduced for byte-exactness.
    w.out.push(b'*');
    w.varint(FIRST_NS_ID + 1);

    // `values` is emitted directly rather than by wrapping the parameters in
    // a temporary element: that wrapper deep-cloned the entire document per
    // render, which was most of the encode cost of a large table.
    let values_id = w.string_id("values");
    w.out.push(b'<');
    w.varint(values_id);
    w.varint(FIRST_NS_ID);
    for param in &doc.params {
        w.element(param);
    }
    // Close asx:values, then asx:abap.
    w.out.push(b'>');
    w.out.push(b'>');
    w.out
}

/// Upper-ish estimate of the rendered size: token overhead plus names (each
/// counted at every occurrence, as if never interned) and values.
fn estimate(doc: &Document) -> usize {
    fn element(e: &Element) -> usize {
        let mut n = 8 + e.name.len();
        for attr in &e.attrs {
            n += 10 + attr.name.len() + attr.value.len();
        }
        n += match &e.content {
            Content::Empty => 0,
            Content::Text(t) => t.len() + (t.len() / TEXT_CHUNK + 1) * 4,
            Content::Bytes(b) => b.len() + 5,
            Content::Elements(kids) => kids.iter().map(element).sum(),
        };
        n
    }
    160 + doc.params.iter().map(element).sum::<usize>()
}
