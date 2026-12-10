//! RFC_PRO field encoding — the message format inside APPC data records.
//!
//! See `docs/spec/03-cpic-fields.md`.

use core::fmt;

/// Length of the EBCDIC message header (spec PRO-1).
pub const PRO_HEADER_LEN: usize = 12;

/// `"RFC000000000"` in EBCDIC cp500, the header observed on every message.
pub const PRO_HEADER: [u8; PRO_HEADER_LEN] = [
    0xd9, 0xc6, 0xc3, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0, 0xf0,
];

/// Tag marking the end of the field sequence (spec PRO-3).
pub const TAG_END: u16 = 0xffff;

/// Bytes of tag + length + repeated tag surrounding a value (spec PRO-2).
const FIELD_OVERHEAD: usize = 6;

/// A `0xffff` *length* means the real length follows as a `u32` (spec PRO-11).
///
/// Not to be confused with `TAG_END`, which is a `0xffff` *tag*: the two sit in
/// different halves of the header and never collide.
const EXTENDED_LENGTH: usize = 0xffff;
/// Bytes the extended length adds to a field's header.
const EXTENDED_LENGTH_BYTES: usize = 4;

/// Field tags (spec PRO-5).
///
/// Kept as a `u16` newtype rather than an enum: the protocol has more tags than
/// we have evidence for, and an unknown tag must round-trip rather than fail to
/// parse — the tracing proxy has to display traffic we do not fully understand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tag(pub u16);

impl Tag {
    pub const DESTINATION: Tag = Tag(0x0006);
    pub const CLIENT_ADDRESS: Tag = Tag(0x0007);
    pub const PARTNER_HOST: Tag = Tag(0x0008);
    pub const KERNEL: Tag = Tag(0x000b);
    pub const CONNECTION_TYPE: Tag = Tag(0x0011);
    pub const KERNEL_RELEASE: Tag = Tag(0x0012);
    pub const KERNEL_PATCH: Tag = Tag(0x0013);
    pub const SYSTEM_CODEPAGE: Tag = Tag(0x0016);
    pub const PARTNER_SYSTEM: Tag = Tag(0x0018);
    pub const START: Tag = Tag(0x0101);
    pub const FUNCTION: Tag = Tag(0x0102);
    pub const PROTOCOL_VERSION: Tag = Tag(0x0103);
    pub const CAPABILITIES: Tag = Tag(0x0106);
    pub const USER: Tag = Tag(0x0111);
    pub const CLIENT: Tag = Tag(0x0114);
    pub const LANGUAGE: Tag = Tag(0x0115);
    pub const PASSWORD: Tag = Tag(0x0117);
    /// SAP SSO2 logon ticket (`MYSAPSSO2`), base64, carried in the wsRFC logon
    /// record in place of `User`/`Password` (spec WS-12).
    pub const SSO2_TICKET: Tag = Tag(0x0670);
    pub const PROGRAM: Tag = Tag(0x0130);
    pub const LOGON_STATUS: Tag = Tag(0x0161);
    pub const PARAMETER_NAME: Tag = Tag(0x0201);
    pub const PARAMETER_VALUE: Tag = Tag(0x0203);
    pub const REQUESTED_OUTPUT: Tag = Tag(0x0205);
    pub const TABLE_NAME: Tag = Tag(0x0301);
    pub const TABLE_HEADER: Tag = Tag(0x0302);
    pub const TABLE_CONTENT: Tag = Tag(0x0303);
    /// Table rows carried compressed (spec TBL-2). Large tables arrive this
    /// way instead of as `TABLE_CONTENT`.
    pub const TABLE_COMPRESSED: Tag = Tag(0x0304);
    pub const TABLE_COMPRESSED_CHUNK: Tag = Tag(0x0305);
    /// Row count accompanying a table (spec PRO-7).
    pub const TABLE_ROW_COUNT: Tag = Tag(0x0330);
    /// Opens the reply section belonging to the *n*-th table the call sent
    /// (spec TBL-10). One per input table, in the order they were sent.
    pub const TABLE_SECTION_BEGIN: Tag = Tag(0x0331);
    /// Closes the section opened by `TABLE_SECTION_BEGIN` with the same index.
    pub const TABLE_SECTION_END: Tag = Tag(0x0336);
    /// Header of a row-removing delta operation (spec TBL-10). Carries the
    /// same 12-byte header as `TABLE_DELTA_ROW_OP`, and no row follows it.
    pub const TABLE_DELTA_DELETE: Tag = Tag(0x0332);
    /// Header of a delta operation that carries a row, which follows as
    /// `TABLE_DELTA_ROW` (spec TBL-10): append, insert or modify.
    pub const TABLE_DELTA_ROW_OP: Tag = Tag(0x0333);
    /// The row belonging to the preceding `TABLE_DELTA_ROW_OP`.
    pub const TABLE_DELTA_ROW: Tag = Tag(0x0334);
    /// Header of a delta block that *replaces* the table's content, which then
    /// follows as an ordinary `TableHeader` plus content (spec TBL-10).
    pub const TABLE_DELTA_REPLACE: Tag = Tag(0x0335);
    /// Brackets a deep-value section, empty both times (spec DEEP-1). Deep
    /// structures travel as XML here and never as a `ParameterValue`.
    pub const DEEP_SECTION: Tag = Tag(0x3c02);
    /// UTF-8 XML content of a deep section, split at arbitrary points.
    pub const DEEP_CONTENT: Tag = Tag(0x3c05);
    /// Opens a basXML section, always length 2 carrying `01 01` (spec BXML-1).
    ///
    /// A basXML call *replaces* the classic body: where these three tags
    /// appear there are no `ParameterName`/`ParameterValue` pairs and no table
    /// content, because every parameter is inside the document.
    pub const BASXML_VERSION: Tag = Tag(0x4000);
    /// The document itself: raw DEFLATE (RFC 1951, no zlib header, no SAP LZH
    /// prefix) of a token stream beginning with the ASCII magic `BXML`.
    pub const BASXML_PAYLOAD: Tag = Tag(0x4002);
    /// Closes a basXML section, always empty (spec BXML-1).
    pub const BASXML_END: Tag = Tag(0x4004);
    /// ABAP error reporting (spec PRO-10). These, not `LogonStatus`, are how a
    /// failure is signalled.
    pub const ABAP_EXCEPTION_KEY: Tag = Tag(0x0401);
    pub const ABAP_ERROR_MESSAGE: Tag = Tag(0x0402);
    pub const ABAP_RUNTIME_ID: Tag = Tag(0x0403);
    pub const ABAP_T100_TEXT: Tag = Tag(0x0404);
    pub const ABAP_MESSAGE_V1: Tag = Tag(0x0411);
    pub const ABAP_MESSAGE_V2: Tag = Tag(0x0412);
    pub const ABAP_MESSAGE_V3: Tag = Tag(0x0413);
    pub const ABAP_MESSAGE_V4: Tag = Tag(0x0414);
    /// The T100 message's own identity (spec PRO-10a): class, type and number
    /// as separate fields, which is how a caller switches on a message rather
    /// than matching its text.
    pub const ABAP_MESSAGE_CLASS: Tag = Tag(0x0415);
    pub const ABAP_MESSAGE_TYPE: Tag = Tag(0x0416);
    pub const ABAP_MESSAGE_NUMBER: Tag = Tag(0x0417);
    /// Logon identity echoed back by the server.
    pub const SESSION_USER: Tag = Tag(0x0150);
    pub const SESSION_CLIENT: Tag = Tag(0x0151);
    pub const SESSION_LANGUAGE: Tag = Tag(0x0152);
    /// System identification returned during logon.
    pub const SYSTEM_ID: Tag = Tag(0x0450);
    pub const SYSTEM_NAME: Tag = Tag(0x0451);
    pub const SYSTEM_NUMBER: Tag = Tag(0x0452);
    pub const SYSTEM_HOST: Tag = Tag(0x0453);
    /// 16-byte value the client generates and the server echoes verbatim; it
    /// identifies the conversation above the CPIC layer.
    pub const SESSION_NONCE: Tag = Tag(0x0514);
    pub const END: Tag = Tag(TAG_END);

    /// Human-readable name, for tracing output. `None` when unidentified.
    pub fn name(self) -> Option<&'static str> {
        Some(match self {
            Tag::DESTINATION => "Destination",
            Tag::CLIENT_ADDRESS => "ClientAddress",
            Tag::PARTNER_HOST => "PartnerHost",
            Tag::KERNEL => "Kernel",
            Tag::CONNECTION_TYPE => "ConnectionType",
            Tag::KERNEL_RELEASE => "KernelRelease",
            Tag::KERNEL_PATCH => "KernelPatch",
            Tag::SYSTEM_CODEPAGE => "SystemCodePage",
            Tag::PARTNER_SYSTEM => "PartnerSystem",
            Tag::START => "Start",
            Tag::FUNCTION => "Function",
            Tag::PROTOCOL_VERSION => "ProtocolVersion",
            Tag::CAPABILITIES => "Capabilities",
            Tag::USER => "User",
            Tag::CLIENT => "Client",
            Tag::LANGUAGE => "Language",
            Tag::PASSWORD => "Password",
            Tag::PROGRAM => "Program",
            Tag::LOGON_STATUS => "LogonStatus",
            Tag::PARAMETER_NAME => "ParameterName",
            Tag::PARAMETER_VALUE => "ParameterValue",
            Tag::REQUESTED_OUTPUT => "RequestedOutput",
            Tag::TABLE_NAME => "TableName",
            Tag::TABLE_HEADER => "TableHeader",
            Tag::TABLE_CONTENT => "TableContent",
            Tag::TABLE_COMPRESSED => "TableCompressed",
            Tag::TABLE_COMPRESSED_CHUNK => "TableCompressedChunk",
            Tag::TABLE_ROW_COUNT => "TableRowCount",
            Tag::DEEP_SECTION => "DeepSection",
            Tag::DEEP_CONTENT => "DeepContent",
            Tag::BASXML_VERSION => "BasxmlVersion",
            Tag::BASXML_PAYLOAD => "BasxmlPayload",
            Tag::BASXML_END => "BasxmlEnd",
            Tag::TABLE_SECTION_BEGIN => "TableSectionBegin",
            Tag::TABLE_SECTION_END => "TableSectionEnd",
            Tag::TABLE_DELTA_DELETE => "TableDeltaDelete",
            Tag::TABLE_DELTA_ROW_OP => "TableDeltaRowOp",
            Tag::TABLE_DELTA_ROW => "TableDeltaRow",
            Tag::TABLE_DELTA_REPLACE => "TableDeltaReplace",
            Tag::ABAP_EXCEPTION_KEY => "AbapExceptionKey",
            Tag::ABAP_ERROR_MESSAGE => "AbapErrorMessage",
            Tag::ABAP_RUNTIME_ID => "AbapRuntimeId",
            Tag::ABAP_T100_TEXT => "AbapT100Text",
            Tag::ABAP_MESSAGE_V1 => "AbapMessageV1",
            Tag::ABAP_MESSAGE_V2 => "AbapMessageV2",
            Tag::ABAP_MESSAGE_V3 => "AbapMessageV3",
            Tag::ABAP_MESSAGE_V4 => "AbapMessageV4",
            Tag::ABAP_MESSAGE_CLASS => "AbapMessageClass",
            Tag::ABAP_MESSAGE_TYPE => "AbapMessageType",
            Tag::ABAP_MESSAGE_NUMBER => "AbapMessageNumber",
            Tag::SESSION_USER => "SessionUser",
            Tag::SESSION_CLIENT => "SessionClient",
            Tag::SESSION_LANGUAGE => "SessionLanguage",
            Tag::SYSTEM_ID => "SystemId",
            Tag::SYSTEM_NAME => "SystemName",
            Tag::SYSTEM_NUMBER => "SystemNumber",
            Tag::SYSTEM_HOST => "SystemHost",
            Tag::SESSION_NONCE => "SessionNonce",
            Tag::END => "End",
            _ => return None,
        })
    }

    /// True for tags whose value must never appear in a trace or log.
    pub fn is_sensitive(self) -> bool {
        self == Tag::PASSWORD
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name}(0x{:04x})", self.0),
            None => write!(f, "0x{:04x}", self.0),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProError {
    /// The 12-byte EBCDIC header was missing or wrong.
    BadHeader,
    /// A field ran past the end of the buffer.
    Truncated { offset: usize },
    /// The trailing tag did not match the leading one (spec PRO-2). The stream
    /// is desynchronised and nothing after this point can be trusted.
    TerminatorMismatch {
        offset: usize,
        opened: u16,
        closed: u16,
    },
    /// No `0xffff` field was found before the buffer ran out.
    MissingEndMarker,
    /// More fields than the configured budget. A peer can otherwise send a
    /// large frame of empty fields and force an enormous field vector.
    TooManyFields { limit: usize },
    /// A value exceeded what the 16-bit length field can express.
    ValueTooLong { len: usize },
}

impl fmt::Display for ProError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProError::BadHeader => write!(f, "not an RFC_PRO message: bad EBCDIC header"),
            ProError::Truncated { offset } => {
                write!(f, "RFC_PRO field at offset {offset} is truncated")
            }
            ProError::TerminatorMismatch {
                offset,
                opened,
                closed,
            } => write!(
                f,
                "RFC_PRO field at offset {offset} opened with tag 0x{opened:04x} \
                 but closed with 0x{closed:04x}"
            ),
            ProError::MissingEndMarker => {
                write!(f, "RFC_PRO message ended without a 0xffff marker")
            }
            ProError::TooManyFields { limit } => {
                write!(f, "RFC_PRO message contains more than {limit} fields")
            }
            ProError::ValueTooLong { len } => write!(
                f,
                "RFC_PRO value of {len} bytes exceeds the 16-bit length field"
            ),
        }
    }
}

impl ProError {
    /// The byte offset the error points at, when it carries one.
    ///
    /// A desync (`Truncated`, `TerminatorMismatch`) names the offset where the
    /// stream stopped making sense; that is the anchor for a [`hex_window`] of
    /// the surrounding bytes. The rest have no single offset.
    pub fn offset(&self) -> Option<usize> {
        match self {
            ProError::Truncated { offset } | ProError::TerminatorMismatch { offset, .. } => {
                Some(*offset)
            }
            _ => None,
        }
    }
}

impl core::error::Error for ProError {}

/// Renders a single field value for tracing: as text when it plausibly is text
/// (ASCII, or UTF-16LE after codepage negotiation, spec PRO-6), and as a short
/// hex blob otherwise. The one place this heuristic lives, so a trace and the
/// capture proxy render a value the same way.
pub fn dump_field_value(value: &[u8]) -> String {
    use core::fmt::Write as _;
    if value.is_empty() {
        return "(empty)".to_string();
    }
    if let Ok(text) = core::str::from_utf8(value) {
        if text.chars().all(|c| !c.is_control() || c == '\n') {
            return format!("{text:?}");
        }
    }
    if value.len() % 2 == 0 && value.iter().skip(1).step_by(2).all(|&b| b == 0) {
        let units: Vec<u16> = value
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        if let Ok(text) = String::from_utf16(&units) {
            return format!("{text:?} (utf-16le)");
        }
    }
    let mut hex = String::new();
    for b in &value[..value.len().min(16)] {
        let _ = write!(hex, "{b:02x} ");
    }
    format!("<{} B> {}", value.len(), hex.trim_end())
}

/// Renders an RFC_PRO payload as a readable field list for tracing and logging.
///
/// One line per field: its tag (named where known, via [`Tag`]'s `Display`) and
/// its [`dump_field_value`], with a value whose tag [`is_sensitive`](Tag::is_sensitive)
/// redacted to its length. On a parse error -- a malformed or non-RFC_PRO
/// record -- it falls back to a [`hex_window`] over the whole payload so the
/// bytes are still visible rather than swallowed.
pub fn dump_fields(payload: &[u8]) -> String {
    use core::fmt::Write as _;
    // SNC is a different envelope, not RFC_PRO. Summarize only its public
    // framing: tokens and exported names may contain authentication material.
    if payload.starts_with(b"SNCFRAME") {
        if payload.len() < 24 {
            return format!("  truncated SNC header ({} bytes; need 24)\n", payload.len());
        }
        let header = u16::from_be_bytes([payload[10], payload[11]]);
        let token = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]);
        let data = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]);
        return format!(
            "  SNC kind=0x{:02x} version={} header={header} token={token} data={data} (contents omitted)\n",
            payload[8], payload[9]
        );
    }
    let mut reader = match ProReader::new(payload) {
        Ok(r) => r,
        Err(_) => return hex_window(payload, 0, payload.len()),
    };
    let mut out = String::new();
    loop {
        match reader.next_field() {
            Ok(Some(field)) => {
                let value = if field.tag.is_sensitive() {
                    format!("<redacted, {} B>", field.value.len())
                } else {
                    dump_field_value(field.value)
                };
                let _ = writeln!(out, "  {:<26} {value}", field.tag.to_string());
            }
            Ok(None) => break,
            Err(e) => {
                let _ = writeln!(out, "  !! {e}");
                break;
            }
        }
    }
    out
}

/// A hex-and-ASCII window of `payload` centred on `center`, for diagnosing a
/// desync whose error carries only a byte offset.
///
/// Up to `radius` bytes either side are shown, in rows of sixteen with offset
/// labels and an ASCII gutter, and the row holding `center` is marked. This is
/// the byte view CLAUDE.md's bisection recipe calls for, which a bare offset
/// cannot give. It renders raw bytes and cannot know which field a byte belongs
/// to, so it does not redact: a caller holding parsed fields should prefer a
/// field-level renderer that honours [`Tag::is_sensitive`].
pub fn hex_window(payload: &[u8], center: usize, radius: usize) -> String {
    use core::fmt::Write as _;
    if payload.is_empty() {
        return "(empty payload)".to_string();
    }
    let start = center.saturating_sub(radius) & !0xf; // align down to a row
    let last = center.saturating_add(radius).min(payload.len() - 1);
    let mut out = String::new();
    let mut row = start;
    while row <= last {
        let _ = write!(out, "{row:08x}  ");
        for col in 0..16 {
            let i = row + col;
            if i < payload.len() {
                let mark = if i == center { '>' } else { ' ' };
                let _ = write!(out, "{mark}{:02x}", payload[i]);
            } else {
                out.push_str("   ");
            }
            if col == 7 {
                out.push(' ');
            }
        }
        out.push_str("  |");
        for col in 0..16 {
            let i = row + col;
            if i < payload.len() {
                let b = payload[i];
                out.push(if (0x20..0x7f).contains(&b) { b as char } else { '.' });
            }
        }
        out.push('|');
        row += 16;
        if row <= last {
            out.push('\n');
        }
    }
    out
}

/// One parsed field, borrowing its value from the message buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Field<'a> {
    pub tag: Tag,
    pub value: &'a [u8],
}

impl<'a> Field<'a> {
    /// The value as UTF-8 text, when it is valid UTF-8.
    ///
    /// Most textual values on this layer are ASCII; the heavier codepage work
    /// happens in the value layer above, not here.
    pub fn as_str(&self) -> Option<&'a str> {
        core::str::from_utf8(self.value).ok()
    }
}

/// Default ceiling on the number of fields in one message. Comfortably above
/// anything observed (the largest real message had a few dozen) while bounding
/// what a hostile peer can make us allocate.
pub const DEFAULT_MAX_FIELDS: usize = 100_000;

/// Iterating parser over an RFC_PRO message.
///
/// Borrows the message and yields borrowed fields, so parsing a large payload
/// costs no allocation and no copying.
#[derive(Debug, Clone)]
pub struct ProReader<'a> {
    buf: &'a [u8],
    offset: usize,
    finished: bool,
    fields_read: usize,
    max_fields: usize,
}

impl<'a> ProReader<'a> {
    /// Starts a reader over an APPC data record's payload.
    ///
    /// Spec PRO-1a: the EBCDIC header is present only on the *first* data
    /// record of a conversation; every later record begins directly with a
    /// field. The header is therefore detected rather than required — demanding
    /// it would reject every record after the logon.
    pub fn new(payload: &'a [u8]) -> Result<Self, ProError> {
        let offset = if payload.len() >= PRO_HEADER_LEN && payload[..3] == PRO_HEADER[..3] {
            PRO_HEADER_LEN
        } else {
            0
        };
        if payload.len() < offset + 4 {
            return Err(ProError::BadHeader);
        }
        Ok(Self {
            buf: payload,
            offset,
            finished: false,
            fields_read: 0,
            max_fields: DEFAULT_MAX_FIELDS,
        })
    }

    /// Resumes parsing at a known-good field boundary.
    ///
    /// Reassembling a fragmented reply otherwise means re-parsing the whole
    /// accumulated buffer after every fragment, which is quadratic: a 20 MB
    /// reply arrives in some 750 fragments, and re-walking twenty thousand
    /// fields each time dominates the client's cost.
    pub fn resume_at(payload: &'a [u8], offset: usize) -> Self {
        Self {
            buf: payload,
            offset,
            finished: false,
            fields_read: 0,
            max_fields: DEFAULT_MAX_FIELDS,
        }
    }

    /// Whether the end marker has been seen.
    pub fn finished(&self) -> bool {
        self.finished
    }

    /// Scans forward without collecting, reporting how far it got.
    ///
    /// `Ok(None)` means the end marker was reached. `Ok(Some(offset))` means
    /// the buffer ran out on a clean field boundary and more bytes are needed;
    /// parsing can resume there once they arrive.
    pub fn scan(mut self) -> Result<Option<usize>, ProError> {
        loop {
            let boundary = self.offset;
            match self.next_field() {
                Ok(Some(_)) => continue,
                Ok(None) => return Ok(None),
                Err(ProError::Truncated { .. }) | Err(ProError::MissingEndMarker) => {
                    return Ok(Some(boundary))
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Overrides the field-count budget.
    pub fn with_max_fields(mut self, max_fields: usize) -> Self {
        self.max_fields = max_fields;
        self
    }

    /// Byte offset just past the `0xffff` end marker, once reached.
    ///
    /// Spec PRO-4: an 8-byte trailer follows, so this is how a caller finds
    /// where the field data actually stops.
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Reads the next field, or `None` after the end marker.
    pub fn next_field(&mut self) -> Result<Option<Field<'a>>, ProError> {
        if self.finished {
            return Ok(None);
        }
        if self.offset == self.buf.len() {
            // Ended cleanly on a field boundary but without the 0xffff marker.
            return Err(ProError::MissingEndMarker);
        }
        if self.offset.saturating_add(4) > self.buf.len() {
            return Err(ProError::Truncated {
                offset: self.offset,
            });
        }

        let tag = u16::from_be_bytes([self.buf[self.offset], self.buf[self.offset + 1]]);
        let mut len =
            u16::from_be_bytes([self.buf[self.offset + 2], self.buf[self.offset + 3]]) as usize;

        let mut value_start = self.offset + 4;
        // Spec PRO-11: a value too big for the u16 length declares 0xffff and
        // carries its real length as a u32. Read as a plain 65535-byte value,
        // the closing tag lands in the middle of the data and the stream looks
        // desynchronised -- which is what a 99 857-byte ODP data package did.
        if len == EXTENDED_LENGTH {
            if value_start.saturating_add(EXTENDED_LENGTH_BYTES) > self.buf.len() {
                return Err(ProError::Truncated {
                    offset: self.offset,
                });
            }
            len = u32::from_be_bytes([
                self.buf[value_start],
                self.buf[value_start + 1],
                self.buf[value_start + 2],
                self.buf[value_start + 3],
            ]) as usize;
            value_start += EXTENDED_LENGTH_BYTES;
        }
        // Checked: `len` is attacker-controlled and, in the extended form, a
        // full u32. On a 32-bit target the sum can wrap and then pass a bounds
        // check it should have failed.
        let Some(value_end) = value_start.checked_add(len) else {
            return Err(ProError::Truncated {
                offset: self.offset,
            });
        };
        if value_end.saturating_add(2) > self.buf.len() {
            return Err(ProError::Truncated {
                offset: self.offset,
            });
        }

        let closed = u16::from_be_bytes([self.buf[value_end], self.buf[value_end + 1]]);
        if closed != tag {
            return Err(ProError::TerminatorMismatch {
                offset: self.offset,
                opened: tag,
                closed,
            });
        }

        self.fields_read += 1;
        if self.fields_read > self.max_fields {
            return Err(ProError::TooManyFields {
                limit: self.max_fields,
            });
        }

        self.offset = value_end + 2;
        if tag == TAG_END {
            self.finished = true;
            return Ok(None);
        }

        Ok(Some(Field {
            tag: Tag(tag),
            value: &self.buf[value_start..value_end],
        }))
    }

    /// Collects the whole message, erroring if it lacks an end marker.
    pub fn collect_fields(mut self) -> Result<Vec<Field<'a>>, ProError> {
        let mut out = Vec::new();
        while let Some(field) = self.next_field()? {
            out.push(field);
        }
        if !self.finished {
            return Err(ProError::MissingEndMarker);
        }
        Ok(out)
    }
}

/// The outcome of feeding one data record to a [`ProReassembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reassembly {
    /// The message is complete; take it with [`ProReassembler::into_message`].
    Complete,
    /// A field boundary was reached mid-message; feed the next record.
    NeedMore,
    /// The accumulated message is empty -- the server answered with an empty
    /// data record. Per spec PRO/APPC, this means the *request* was malformed,
    /// not that the server rejected it; the driver reports it as such.
    Empty,
}

/// Reassembles an RFC_PRO message split across several APPC data records
/// (spec APPC-6).
///
/// A large reply arrives as several `0x05` records; one record is not one
/// message. This owns the accumulation buffer and the resume offset so each
/// record's bytes are scanned once, from the last field boundary, keeping
/// reassembly linear. Both the blocking and async drivers feed records into
/// this one implementation, so the subtle resume-offset handling the notes warn
/// about lives in a single tested place rather than transcribed per driver.
///
/// The buffer is a `Vec<u8>` unless the caller supplies its own
/// ([`with_buffer`](Self::with_buffer)): the blocking client reassembles into
/// an `erpl_proto::ImageBuf`, so a large reply is not a glibc block whose free
/// raises the allocator's mmap threshold (BENCHMARKS.md, "Why peak memory was
/// higher").
#[derive(Debug, Default)]
pub struct ProReassembler<B = Vec<u8>> {
    buffer: B,
    scan_from: Option<usize>,
}

/// Storage a [`ProReassembler`] accumulates a message into.
pub trait ReassemblyBuffer: AsRef<[u8]> {
    /// Appends `bytes`.
    fn append(&mut self, bytes: &[u8]);
}

impl ReassemblyBuffer for Vec<u8> {
    fn append(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes)
    }
}

impl ProReassembler {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<B: ReassemblyBuffer> ProReassembler<B> {
    /// A reassembler that accumulates into `buffer`, which should be empty.
    pub fn with_buffer(buffer: B) -> Self {
        ProReassembler { buffer, scan_from: None }
    }

    /// Appends one data record's payload and reports whether the message is
    /// now complete. A codec error (a desync) is returned so the caller can
    /// attach a byte window of [`buffer`](Self::buffer) around its offset.
    pub fn push(&mut self, data: &[u8]) -> Result<Reassembly, ProError> {
        self.buffer.append(data);
        let buffer = self.buffer.as_ref();
        if buffer.is_empty() {
            return Ok(Reassembly::Empty);
        }
        let reader = match self.scan_from {
            Some(offset) => ProReader::resume_at(buffer, offset),
            None => ProReader::new(buffer)?,
        };
        match reader.scan()? {
            None => Ok(Reassembly::Complete),
            Some(offset) => {
                self.scan_from = Some(offset);
                Ok(Reassembly::NeedMore)
            }
        }
    }

    /// The bytes accumulated so far, for a desync error's hex window.
    pub fn buffer(&self) -> &[u8] {
        self.buffer.as_ref()
    }

    /// Consumes the reassembler and returns the completed message.
    pub fn into_message(self) -> B {
        self.buffer
    }
}

/// Trailing constant after the message-length word (spec PRO-4). Meaning not
/// yet identified; observed identical in every record.
pub const PRO_TRAILER_SUFFIX: [u8; 4] = [0x00, 0x00, 0x85, 0x00];

/// Appends the 8-byte trailer that follows the `0xffff` end marker.
///
/// Spec PRO-4: the first four bytes are the big-endian length of the RFC_PRO
/// message itself, *excluding* this trailer. It is not opaque padding -- a
/// stale value here makes the server read past the end of the message and
/// answer with an empty record and no diagnostic whatsoever.
pub fn append_trailer(message: &mut Vec<u8>) {
    let len = message.len() as u32;
    message.extend_from_slice(&len.to_be_bytes());
    message.extend_from_slice(&PRO_TRAILER_SUFFIX);
}

/// Bytes 0, 1 and 3 of a compressed stream's prefix. Byte 2 varies between
/// streams, so it is not part of the match.
pub const TABLE_COMPRESSION_PREFIX: [(usize, u8); 3] = [(0, 0x7b), (1, 0x02), (3, 0xea)];

/// Offset of SAP's compression header within the stream.
pub const SAP_COMPRESSION_HEADER_OFFSET: usize = 8;

/// SAP compression header, at offset 8 of a compressed stream: a u32 LE
/// uncompressed length, an algorithm byte, the magic `1f 9d`, and a flag.
pub const SAP_COMPRESSION_MAGIC: [u8; 2] = [0x1f, 0x9d];

/// Describes a reassembled table-content stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableStream {
    /// Raw row bytes, ready to be split by row width.
    Plain,
    /// Compressed; carries the declared uncompressed size and algorithm byte.
    Compressed { uncompressed_len: usize, algorithm: u8 },
}

/// Classifies a reassembled `0x0305` stream.
///
/// The same tag carries both plain and compressed content, distinguished only
/// by this header -- which is why a small table read works while a large one
/// does not. Treating every `0x0305` stream as compressed (or as plain) is
/// wrong in one direction or the other.
pub fn classify_table_stream(stream: &[u8]) -> TableStream {
    // Match on SAP's compression header rather than the outer prefix: the
    // prefix's third byte varies between streams, and keying on it silently
    // mis-classified compressed data as plain.
    if stream.len() >= 16
        && matches!(stream[12], 0x11 | 0x12)
        && stream[13..15] == SAP_COMPRESSION_MAGIC
        && TABLE_COMPRESSION_PREFIX
            .iter()
            .all(|&(i, b)| stream[i] == b)
    {
        return TableStream::Compressed {
            uncompressed_len: u32::from_le_bytes([
                stream[8], stream[9], stream[10], stream[11],
            ]) as usize,
            algorithm: stream[12],
        };
    }
    TableStream::Plain
}

/// Builds an RFC_PRO message.
#[derive(Debug, Default)]
pub struct ProWriter {
    buf: Vec<u8>,
    /// Deferred so `push` stays chainable; surfaced by `finish`. Silently
    /// truncating an over-long value would emit a malformed record that the
    /// peer would misparse.
    error: Option<ProError>,
}

impl ProWriter {
    /// Starts the *first* message of a conversation, which carries the EBCDIC
    /// header (spec PRO-1).
    pub fn new() -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&PRO_HEADER);
        Self { buf, error: None }
    }

    /// Starts any *later* message, which must NOT carry the header
    /// (spec PRO-1a).
    ///
    /// Emitting the header again shifts every field by 12 bytes relative to the
    /// declared message length, and the server responds with an empty record
    /// carrying no diagnostic at all.
    pub fn continuation() -> Self {
        Self {
            buf: Vec::with_capacity(256),
            error: None,
        }
    }

    /// Appends a field.
    ///
    /// An over-long value is recorded as a deferred error rather than
    /// truncated, and is reported by [`ProWriter::finish`].
    pub fn push(&mut self, tag: Tag, value: &[u8]) -> &mut Self {
        if value.len() > u32::MAX as usize {
            if self.error.is_none() {
                self.error = Some(ProError::ValueTooLong { len: value.len() });
            }
            return self;
        }
        self.buf.reserve(FIELD_OVERHEAD + value.len());
        self.buf.extend_from_slice(&tag.0.to_be_bytes());
        // Spec PRO-11. A value of exactly 65535 bytes takes the extended form
        // too: `0xffff` in the u16 always means "a u32 follows", so there is no
        // length it can express directly.
        if value.len() >= EXTENDED_LENGTH {
            self.buf.extend_from_slice(&(EXTENDED_LENGTH as u16).to_be_bytes());
            self.buf
                .extend_from_slice(&(value.len() as u32).to_be_bytes());
        } else {
            self.buf
                .extend_from_slice(&(value.len() as u16).to_be_bytes());
        }
        self.buf.extend_from_slice(value);
        self.buf.extend_from_slice(&tag.0.to_be_bytes());
        self
    }

    /// Writes the `0xffff` end marker and returns the message, or the first
    /// error encountered while building it.
    pub fn finish(mut self) -> Result<Vec<u8>, ProError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.buf.extend_from_slice(&TAG_END.to_be_bytes());
        self.buf.extend_from_slice(&0u16.to_be_bytes());
        self.buf.extend_from_slice(&TAG_END.to_be_bytes());
        Ok(self.buf)
    }
}

/// A gateway diagnostic that arrives in place of an RFC_PRO message.
///
/// The SAP gateway answers some conditions with a NUL-separated text record
/// rather than a protocol message, wrapped in an ordinary APPC data record so
/// nothing below this layer notices. Fed to the RFC_PRO reader it parses as a
/// truncated field, which reads as "the reply is not finished" -- so the
/// reader waits for a continuation that never comes and the call hangs until
/// the I/O timeout, reporting `EAGAIN` and nothing about the cause. The gateway
/// said exactly what was wrong; it just did not say it in RFC_PRO.
///
/// Layout, measured (spec PRO-11): `*ERR*`, a NUL, a digit, a NUL, the
/// message, then NUL-separated numbered detail fields, ending in `*ERR*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayError {
    /// The human-readable cause, e.g. `Conversation 91606338 not found`.
    pub message: String,
    /// Where it came from, e.g. `SAP-Gateway on host vhcala4hci / sapgw00`.
    pub location: String,
}

/// Marker both opening and closing a gateway diagnostic.
const GATEWAY_ERROR_MARKER: &[u8] = b"*ERR*\0";

/// Recognises a gateway diagnostic and reads its text.
///
/// Returns `None` for anything that is not one, so a payload that merely
/// happens to be unparseable stays an ordinary desync.
pub fn parse_gateway_error(payload: &[u8]) -> Option<GatewayError> {
    if !payload.starts_with(GATEWAY_ERROR_MARKER) {
        return None;
    }
    let fields: Vec<String> = payload
        .split(|&b| b == 0)
        .map(|f| String::from_utf8_lossy(f).trim().to_string())
        .collect();
    // Field 0 is the marker and field 1 a severity digit; the message follows.
    let message = fields.get(2).cloned().unwrap_or_default();
    // The location is the last non-empty field before the closing marker, and
    // is only ever context -- an absent one must not lose the message.
    let location = fields
        .iter()
        .rev()
        .find(|f| !f.is_empty() && *f != "*ERR*")
        .cloned()
        .unwrap_or_default();
    Some(GatewayError { message, location })
}

/// A conversation the server ended during logon, before it authenticated
/// anyone (spec APPC-9).
///
/// Sent in place of the logon reply when the logon carries no user or no
/// password: not RFC_PRO, not a gateway `*ERR*` record, but an EBCDIC text
/// record opening with `FREE`. Fed to the RFC_PRO reader it parses as a
/// truncated field at offset 0, which is what a caller was told
/// (erpl-proto#85). SAP's library reports it as `RFC_CLOSED`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreeRecord {
    /// The five-digit number, `00024`.
    pub number: String,
    /// The text, `error during logon`, without the padding.
    pub text: String,
    /// The record from its number on, as SAP's libraries report it:
    /// `00024error during logon` followed by the padding, which cp500 turns
    /// into U+0080 characters.
    pub message: String,
}

/// `FREE` and four blanks, in EBCDIC.
const FREE_MARKER: &[u8] = b"\xc6\xd9\xc5\xc5\x40\x40\x40\x40";

/// Where the five-digit number starts: after the marker, `1 ` and two NULs.
const FREE_NUMBER_AT: usize = 12;
const FREE_TEXT_AT: usize = 17;

/// IBM code page 500 (EBCDIC International), byte to character: the standard
/// table, as Python's `cp500` codec has it. `0x20` is U+0080, which is what
/// turns the record's ASCII-blank padding into the characters SAP reports.
const CP500: [char; 256] = [
    '\u{0}', '\u{1}', '\u{2}', '\u{3}', '\u{9c}', '\u{9}', '\u{86}', '\u{7f}',
    '\u{97}', '\u{8d}', '\u{8e}', '\u{b}', '\u{c}', '\u{d}', '\u{e}', '\u{f}',
    '\u{10}', '\u{11}', '\u{12}', '\u{13}', '\u{9d}', '\u{85}', '\u{8}', '\u{87}',
    '\u{18}', '\u{19}', '\u{92}', '\u{8f}', '\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}',
    '\u{80}', '\u{81}', '\u{82}', '\u{83}', '\u{84}', '\u{a}', '\u{17}', '\u{1b}',
    '\u{88}', '\u{89}', '\u{8a}', '\u{8b}', '\u{8c}', '\u{5}', '\u{6}', '\u{7}',
    '\u{90}', '\u{91}', '\u{16}', '\u{93}', '\u{94}', '\u{95}', '\u{96}', '\u{4}',
    '\u{98}', '\u{99}', '\u{9a}', '\u{9b}', '\u{14}', '\u{15}', '\u{9e}', '\u{1a}',
    '\u{20}', '\u{a0}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e1}', '\u{e3}', '\u{e5}',
    '\u{e7}', '\u{f1}', '\u{5b}', '\u{2e}', '\u{3c}', '\u{28}', '\u{2b}', '\u{21}',
    '\u{26}', '\u{e9}', '\u{ea}', '\u{eb}', '\u{e8}', '\u{ed}', '\u{ee}', '\u{ef}',
    '\u{ec}', '\u{df}', '\u{5d}', '\u{24}', '\u{2a}', '\u{29}', '\u{3b}', '\u{5e}',
    '\u{2d}', '\u{2f}', '\u{c2}', '\u{c4}', '\u{c0}', '\u{c1}', '\u{c3}', '\u{c5}',
    '\u{c7}', '\u{d1}', '\u{a6}', '\u{2c}', '\u{25}', '\u{5f}', '\u{3e}', '\u{3f}',
    '\u{f8}', '\u{c9}', '\u{ca}', '\u{cb}', '\u{c8}', '\u{cd}', '\u{ce}', '\u{cf}',
    '\u{cc}', '\u{60}', '\u{3a}', '\u{23}', '\u{40}', '\u{27}', '\u{3d}', '\u{22}',
    '\u{d8}', '\u{61}', '\u{62}', '\u{63}', '\u{64}', '\u{65}', '\u{66}', '\u{67}',
    '\u{68}', '\u{69}', '\u{ab}', '\u{bb}', '\u{f0}', '\u{fd}', '\u{fe}', '\u{b1}',
    '\u{b0}', '\u{6a}', '\u{6b}', '\u{6c}', '\u{6d}', '\u{6e}', '\u{6f}', '\u{70}',
    '\u{71}', '\u{72}', '\u{aa}', '\u{ba}', '\u{e6}', '\u{b8}', '\u{c6}', '\u{a4}',
    '\u{b5}', '\u{7e}', '\u{73}', '\u{74}', '\u{75}', '\u{76}', '\u{77}', '\u{78}',
    '\u{79}', '\u{7a}', '\u{a1}', '\u{bf}', '\u{d0}', '\u{dd}', '\u{de}', '\u{ae}',
    '\u{a2}', '\u{a3}', '\u{a5}', '\u{b7}', '\u{a9}', '\u{a7}', '\u{b6}', '\u{bc}',
    '\u{bd}', '\u{be}', '\u{ac}', '\u{7c}', '\u{af}', '\u{a8}', '\u{b4}', '\u{d7}',
    '\u{7b}', '\u{41}', '\u{42}', '\u{43}', '\u{44}', '\u{45}', '\u{46}', '\u{47}',
    '\u{48}', '\u{49}', '\u{ad}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{f3}', '\u{f5}',
    '\u{7d}', '\u{4a}', '\u{4b}', '\u{4c}', '\u{4d}', '\u{4e}', '\u{4f}', '\u{50}',
    '\u{51}', '\u{52}', '\u{b9}', '\u{fb}', '\u{fc}', '\u{f9}', '\u{fa}', '\u{ff}',
    '\u{5c}', '\u{f7}', '\u{53}', '\u{54}', '\u{55}', '\u{56}', '\u{57}', '\u{58}',
    '\u{59}', '\u{5a}', '\u{b2}', '\u{d4}', '\u{d6}', '\u{d2}', '\u{d3}', '\u{d5}',
    '\u{30}', '\u{31}', '\u{32}', '\u{33}', '\u{34}', '\u{35}', '\u{36}', '\u{37}',
    '\u{38}', '\u{39}', '\u{b3}', '\u{db}', '\u{dc}', '\u{d9}', '\u{da}', '\u{9f}',
];

fn cp500(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| CP500[b as usize]).collect()
}

/// Recognises a `FREE` record and reads its number and text.
///
/// Layout, measured on a4h (spec APPC-9): `FREE` and four blanks, `1 `, two
/// NUL bytes, a five-digit number, the text, all EBCDIC; then **ASCII** blanks
/// to the end. `None` for anything else.
pub fn parse_free_record(payload: &[u8]) -> Option<FreeRecord> {
    // The whole fixed shape, not the marker alone: `FREE    ` could also open
    // a headerless RFC_PRO message (tag `0xc6d9`), so `1 `, the two NULs and
    // five EBCDIC digits must follow.
    if payload.len() < FREE_TEXT_AT
        || !payload.starts_with(FREE_MARKER)
        || payload[FREE_MARKER.len()..FREE_NUMBER_AT] != *b"\xf1\x40\x00\x00"
        || !payload[FREE_NUMBER_AT..FREE_TEXT_AT].iter().all(|b| (0xf0..=0xf9).contains(b))
    {
        return None;
    }
    // Decoded as SAP's libraries decode it, from the number to the end:
    // cp500 throughout, so each ASCII blank of the padding becomes U+0080.
    // That is the message SAP's node-rfc reports, character for character.
    let body: Vec<u8> = payload[FREE_NUMBER_AT..].iter().copied().take_while(|&b| b != 0x00).collect();
    let text_end = body.iter().skip(FREE_TEXT_AT - FREE_NUMBER_AT).position(|&b| b == 0x20).map_or(body.len(), |i| i + FREE_TEXT_AT - FREE_NUMBER_AT);
    Some(FreeRecord {
        number: cp500(&body[..FREE_TEXT_AT - FREE_NUMBER_AT]),
        text: cp500(&body[FREE_TEXT_AT - FREE_NUMBER_AT..text_end]),
        message: cp500(&body),
    })
}

#[cfg(test)]
mod gateway_error_tests {
    use super::*;

    /// The record a4h's gateway sends for a call on a conversation ABAP has
    /// already dropped -- what a `MESSAGE`-raised failure leaves behind.
    const CONVERSATION_GONE: &[u8] = b"*ERR*\x001\x00Conversation 91606338 not found\x00728\x00SAP-Gateway\x00793\x002\x00/bas/793_REL/src/krn/si/gw/gwxxconn.c\x00960\x00\x00Mon Aug 24 16:11:24 2026\x00\x00\x00\x001201\x00SAP-Gateway on host vhcala4hci / sapgw00\x00\x00\x00\x00\x00*ERR*\x00";

    #[test]
    fn a_gateway_diagnostic_reads_as_its_text() {
        let err = parse_gateway_error(CONVERSATION_GONE).expect("recognised");
        assert_eq!(err.message, "Conversation 91606338 not found");
        assert_eq!(err.location, "SAP-Gateway on host vhcala4hci / sapgw00");
    }

    /// Anything else stays what it was: misreading an ordinary desync as a
    /// gateway message would replace a byte window with an invented sentence.
    #[test]
    fn an_rfc_pro_message_is_not_one() {
        assert_eq!(parse_gateway_error(b"\x05\x00\x00\x00"), None);
        assert_eq!(parse_gateway_error(b""), None);
        assert_eq!(parse_gateway_error(b"*ERR*"), None);
    }

    /// A truncated diagnostic still yields what it does carry.
    #[test]
    fn a_short_diagnostic_still_reports_its_message() {
        let err = parse_gateway_error(b"*ERR*\x001\x00something broke\x00").expect("recognised");
        assert_eq!(err.message, "something broke");
    }
}

#[cfg(test)]
mod free_record_tests {
    use super::*;

    /// The record a4h answers a logon with when it has no user, captured from
    /// SAP's own library (`captures/nwrfc-logon-free-nouser`, the fourth
    /// server frame, past its 80-byte APPC header). SAP's library reports it as
    /// `RFC_CLOSED`, "00024error during logon" followed by the padding decoded
    /// as text.
    const NO_USER: &[u8] = &[
        0xc6, 0xd9, 0xc5, 0xc5, 0x40, 0x40, 0x40, 0x40, 0xf1, 0x40, 0x00, 0x00,
        0xf0, 0xf0, 0xf0, 0xf2, 0xf4, 0x85, 0x99, 0x99, 0x96, 0x99, 0x40, 0x84,
        0xa4, 0x99, 0x89, 0x95, 0x87, 0x40, 0x93, 0x96, 0x87, 0x96, 0x95, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
        0x20
    ];

    #[test]
    fn a_logon_freed_before_authentication_reads_as_its_text() {
        let record = parse_free_record(NO_USER).expect("recognised");
        // As SAP's libraries report it: everything from the number on decoded
        // as cp500, so each ASCII blank of the padding is U+0080 (measured
        // through SAP's node-rfc, which passes the message through intact).
        assert_eq!(record.message, format!("00024error during logon{}", "\u{80}".repeat(62)));
    }

    /// Anything else stays what it was, as with `parse_gateway_error`.
    #[test]
    fn an_rfc_pro_message_or_a_gateway_error_is_not_one() {
        assert_eq!(parse_free_record(b"\xd9\xc6\xc3\xf0\xf0\xf0"), None);
        assert_eq!(parse_free_record(b"*ERR*\x001\x00x\x00"), None);
        assert_eq!(parse_free_record(b""), None);
        assert_eq!(parse_free_record(&NO_USER[..8]), None, "the marker alone is not a record");
    }

    /// Every cp500 character decodes as cp500 does, not only the ones seen so
    /// far: `!` is 0x4f, and a `?` in its place would break the guarantee
    /// that the message is SAP's, character for character.
    #[test]
    fn the_text_is_decoded_as_full_cp500() {
        let mut record = NO_USER.to_vec();
        record[34] = 0x4f; // the last byte of "logon"
        let message = parse_free_record(&record).expect("recognised").message;
        assert!(message.starts_with("00024error during logo!"), "{message:?}");
        assert_eq!(parse_free_record(NO_USER).unwrap().text, "error during logon");
        assert_eq!(parse_free_record(NO_USER).unwrap().number, "00024");
    }

    /// Only the whole fixed shape counts: the marker could also open a
    /// headerless RFC_PRO message (tag `0xc6d9`), so the `1 `, the two NULs
    /// and five digits must all be there too.
    #[test]
    fn the_marker_without_the_rest_of_the_shape_is_not_one() {
        let mut no_digits = NO_USER.to_vec();
        no_digits[14] = 0x40;
        assert_eq!(parse_free_record(&no_digits), None);
        let mut no_nuls = NO_USER.to_vec();
        no_nuls[10] = 0x40;
        assert_eq!(parse_free_record(&no_nuls), None);
    }
}
