//! Building a bgRFC unit's `BGRFC_DEST_SHIP` payload (spec BGR-1..BGR-11).
//!
//! A unit is a compressed container carrying one block per call, plus two
//! fixed-width companions. Everything past a block's function name is an
//! ordinary RFC_PRO field sequence (BGR-9), so [`crate::cpic::ProWriter`]
//! writes it; only the parts BGR-5 still lists as unread come from
//! [`crate::bgrfc_templates`].

use crate::bgrfc_templates as tpl;
use crate::compress;
use crate::cpic::{ProError, ProWriter, Tag};

/// Bytes in front of the SAP compression header (spec BGR-2).
const CODEPAGE_PREFIX: [u8; 8] = [0xff, 0x06, 0x02, 0x01, 0x02, 0x02, 0x80, 0x00];

/// The container header's width, which the BGR-4 length excludes.
const HEADER_LEN: usize = 120;

/// Width of the function-name field inside a block: `CHAR(30)`, UTF-16.
const NAME_FIELD: usize = 60;

/// `UNIT_KIND`: a plain unit, and a queued one (spec BGR-8).
pub const KIND_TRANSACTIONAL: [u8; 4] = [0x49, 0xa0, 0xfe, 0x53];
pub const KIND_QUEUED: [u8; 4] = [0x47, 0xa0, 0xfe, 0x53];

/// ABAP writes a boolean as `CHAR(1)`: a space, or `X` (spec BGR-6).
fn abap_flag(on: bool) -> u16 {
    if on {
        u16::from(b'X')
    } else {
        u16::from(b' ')
    }
}

/// Writes `text` as UTF-16 into a fixed-width field, NUL-padded.
///
/// The character fields pad with NUL, not blanks -- unlike the `CHAR(1)`
/// booleans, whose false value is a space (spec BGR-6).
///
/// Over-long input is truncated **at a character boundary**. The field's width
/// is counted in UTF-16 code units and an astral character is two of them, so
/// truncating by code unit can leave a lone surrogate: not valid UTF-16, and
/// not something to hand ABAP. A character that does not fit whole is dropped
/// whole, leaving the remaining unit NUL like any other padding.
fn put_text(dst: &mut [u8], at: usize, chars: usize, text: &str) {
    let field = &mut dst[at..at + chars * 2];
    field.fill(0);
    let mut written = 0usize;
    let mut buf = [0u16; 2];
    for ch in text.chars() {
        let units = ch.encode_utf16(&mut buf);
        if written + units.len() > chars {
            break;
        }
        for unit in units.iter() {
            field[written * 2..written * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            written += 1;
        }
    }
}

/// Writes a UTF-16 code unit at a byte offset.
fn put_unit(dst: &mut [u8], at: usize, value: u16) {
    dst[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

/// The nine attributes a unit may carry (spec BGR-6).
#[derive(Debug, Clone, Default)]
pub struct UnitAttributes {
    pub kernel_trace: bool,
    pub sat_trace: bool,
    pub unit_history: bool,
    pub lock: bool,
    pub no_commit_check: bool,
    pub user: Option<String>,
    pub client: Option<String>,
    pub t_code: Option<String>,
    pub program: Option<String>,
}

/// Who is sending the unit. These end up in the container's identity fields
/// and in `SSTATE`, and are the caller's own description of itself.
#[derive(Debug, Clone)]
pub struct ClientIdentity {
    /// The SAP application server host.
    pub sap_host: String,
    /// This machine's host name.
    pub client_host: String,
    /// This machine's address, as text.
    pub client_address: String,
    /// This machine's IPv6 address, as text. The reference sends both, and a
    /// unit missing one is 56 bytes shorter than the server expects.
    pub client_address_v6: String,
    /// The program name reported to ABAP.
    pub program: String,
    /// The partner's kernel release, e.g. `753`.
    pub kernel_release: String,
    /// The partner's kernel patch line.
    pub kernel_patch: String,
}

/// One call in a unit.
#[derive(Debug, Clone)]
pub struct UnitCall {
    pub function: String,
    /// `ParameterName`/`ParameterValue` pairs, already encoded.
    pub parameters: Vec<(String, Vec<u8>)>,
    /// `TABLES` parameters, written after the values (spec BGR-15).
    pub tables: Vec<crate::arfc::TableInput>,
    /// Whether the module is basXML-enabled (`REMOTE_BASXML_SUPPORTED`, spec
    /// BXML-10). The block's option string says so -- `basxml=1,` -- although
    /// the call itself is serialised classically (spec BGR-15).
    pub basxml: bool,
}

/// Builds the `SDATA` value: the 16-byte prefix, then the LZH-compressed
/// container (spec BGR-2).
pub fn build_sdata(
    calls: &[UnitCall],
    nonce: &[u8; 16],
    identity: &ClientIdentity,
    codepage: &str,
) -> Result<Vec<u8>, ProError> {
    let container = build_container(calls, nonce, identity)?;

    let mut out = Vec::with_capacity(container.len() / 2 + 32);
    out.extend_from_slice(&CODEPAGE_PREFIX);
    // The codepage as four ASCII digits, then four zero bytes.
    let cp = codepage.as_bytes();
    out.extend_from_slice(&cp[..4.min(cp.len())]);
    // Four ASCII digits, whatever the caller passed.
    out.resize(CODEPAGE_PREFIX.len() + 4, b'0');
    out.extend_from_slice(&[0, 0, 0, 0]);

    // The ordinary SAP compression header (spec CMP-1): the uncompressed
    // length, a version/algorithm byte of 0x12 -- version 1, algorithm 2
    // (LZH) -- then the magic `1f 9d` and a flag byte, `02` in every
    // reference capture. Zeros there are refused by ABAP's IMPORT with
    // IMPORT_INIT_DECOMPRESS_FAILED before it reads a single symbol (BGR-5).
    let uncompressed = u32::try_from(container.len()).map_err(|_| ProError::ValueTooLong {
        len: container.len(),
    })?;
    out.extend_from_slice(&uncompressed.to_le_bytes());
    out.extend_from_slice(&[0x12, 0x1f, 0x9d, 0x02]);
    out.extend_from_slice(&compress::lzh_compress(&container));
    Ok(out)
}

/// Builds the inflated container: a global header, then one block per call.
pub fn build_container(
    calls: &[UnitCall],
    nonce: &[u8; 16],
    identity: &ClientIdentity,
) -> Result<Vec<u8>, ProError> {
    let mut out = tpl::GLOBAL_HEADER.to_vec();
    // Spec BGR-10: the call count is a big-endian u32 at offset 124.
    let count =
        u32::try_from(calls.len()).map_err(|_| ProError::ValueTooLong { len: calls.len() })?;
    out[124..128].copy_from_slice(&count.to_be_bytes());

    for call in calls {
        out.extend_from_slice(&tpl::BLOCK_HEAD);

        // The function name, CHAR(30) blank-padded -- blanks here, not NULs:
        // this is the container's own descriptor, not one of the BGR-6
        // attribute fields.
        let mut name = vec![0u8; NAME_FIELD];
        for (j, u) in " ".repeat(30).encode_utf16().enumerate() {
            name[j * 2..j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        for (j, u) in call.function.encode_utf16().take(30).enumerate() {
            name[j * 2..j * 2 + 2].copy_from_slice(&u.to_le_bytes());
        }
        out.extend_from_slice(&name);
        // The template ends in the opening `bd ca` of the first chunk and that
        // chunk's length; the length is the block's own (spec BGR-13), so it
        // is written here rather than taken from the template.
        let mut middle = tpl::BLOCK_MIDDLE[..tpl::BLOCK_MIDDLE.len() - 4].to_vec();
        // `basxml=0,` follows the six-byte `bd ca <len>`: its digit is the
        // low byte of UTF-16 character 7, at offset 20 (spec BGR-15).
        if call.basxml {
            middle[BASXML_DIGIT] = b'1';
        }
        out.extend_from_slice(&middle);
        push_chunks(&mut out, &build_block_fields(call, nonce, identity)?)?;
        out.extend_from_slice(&tpl::BLOCK_END);
    }
    out.extend_from_slice(&tpl::CONTAINER_END);

    // Spec BGR-4: a big-endian u32 at offset 7 covering all but the header.
    //
    // Refused rather than truncated. A container past u32::MAX would wrap to a
    // small number here and be shipped as a well-formed unit describing the
    // wrong length -- the failure would surface inside ABAP, far from the
    // cause.
    let body = u32::try_from(out.len() - HEADER_LEN).map_err(|_| ProError::ValueTooLong {
        len: out.len() - HEADER_LEN,
    })?;
    out[7..11].copy_from_slice(&body.to_be_bytes());
    Ok(out)
}

/// The digit of `basxml=0,` in `BLOCK_MIDDLE` (UTF-16, low byte; spec BGR-15).
const BASXML_DIGIT: usize = 20;

/// The largest chunk of a block's field sequence (spec BGR-13).
const CHUNK: usize = 28_560;

/// Writes a block's field sequence as chunks, after the template's opening
/// `bd ca` (spec BGR-13): chunk 1 is its length then its bytes; each later
/// chunk `k` is introduced by `cb bc 00 00 00 04 <k>` and its own `bd ca`.
/// Every length and index is a big-endian `u32`.
fn push_chunks(out: &mut Vec<u8>, fields: &[u8]) -> Result<(), ProError> {
    for (k, chunk) in fields.chunks(CHUNK).enumerate() {
        if k > 0 {
            out.extend_from_slice(&[0xcb, 0xbc, 0x00, 0x00, 0x00, 0x04]);
            let index =
                u32::try_from(k + 1).map_err(|_| ProError::ValueTooLong { len: fields.len() })?;
            out.extend_from_slice(&index.to_be_bytes());
            out.extend_from_slice(&[0xbd, 0xca]);
        }
        // `chunk.len()` is at most CHUNK, so it always fits.
        out.extend_from_slice(&(chunk.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    Ok(())
}

/// The caller's session, as a shipped call carries it ahead of its call record:
/// a bgRFC block (spec BGR-9) and a tRFC/qRFC `DATA` payload (spec TXN-6) alike.
/// The server restores the caller's attributes from it when it runs the call.
pub fn write_session_preamble(w: &mut ProWriter, nonce: &[u8; 16], id: &ClientIdentity) {
    fn u16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }
    w.push(Tag::START, &tpl::PREAMBLE_START);
    // 3593, which is the container's own version and not the logon record's
    // 3595 (spec BGR-9).
    w.push(Tag::PROTOCOL_VERSION, &3593u32.to_be_bytes());
    w.push(Tag::CAPABILITIES, &tpl::PREAMBLE_CAPABILITIES);
    w.push(Tag::SESSION_NONCE, nonce);
    w.push(Tag::CLIENT_ADDRESS, &u16le(&id.client_address));
    w.push(Tag::PARTNER_SYSTEM, &u16le(&id.client_address_v6));
    w.push(Tag::CONNECTION_TYPE, &u16le("E"));
    w.push(Tag::KERNEL_RELEASE, &u16le(&id.kernel_release));
    w.push(Tag::KERNEL_PATCH, &u16le(&id.kernel_patch));
    w.push(Tag::PARTNER_HOST, &u16le(&id.client_host));
    w.push(Tag::DESTINATION, &u16le(&id.sap_host));
    w.push(Tag::PROGRAM, &u16le(&id.program));
}

/// One block's field sequence: the session preamble, the client's identity,
/// then an ordinary call record (spec BGR-9).
fn build_block_fields(
    call: &UnitCall,
    nonce: &[u8; 16],
    id: &ClientIdentity,
) -> Result<Vec<u8>, ProError> {
    fn u16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    let mut w = ProWriter::continuation();
    write_session_preamble(&mut w, nonce, id);

    // The call record proper. No `RequestedOutput`: a shipped call names no
    // outputs, exactly as a tRFC one does not (spec TXN-3, BGR-9).
    w.push(Tag(0x0502), &[]);
    w.push(Tag::KERNEL, &u16le(&id.kernel_release));
    w.push(Tag::FUNCTION, &u16le(&call.function));
    for (name, value) in &call.parameters {
        w.push(Tag::PARAMETER_NAME, &u16le(name));
        w.push(Tag::PARAMETER_VALUE, value);
    }
    crate::arfc::write_shipped_tables(&mut w, &call.tables).map_err(|e| match e {
        crate::arfc::TableError::TooLarge { value, .. } => ProError::ValueTooLong { len: value },
    })?;
    w.finish()
}

/// A UTC instant, given as seconds since the Unix epoch, as an ABAP
/// `TIMESTAMP`: `P(8)`, the fifteen digits `0YYYYMMDDhhmmss` then sign `C`.
pub fn packed_timestamp(unix_seconds: u64) -> [u8; 8] {
    // Days to a Gregorian date (H. Hinnant's `civil_from_days`).
    let z = (unix_seconds / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let secs = unix_seconds % 86_400;
    let digits = format!(
        "0{:04}{:02}{:02}{:02}{:02}{:02}",
        year.clamp(0, 9999),
        month,
        day,
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    );
    let mut nibbles: Vec<u8> = digits.bytes().map(|b| b - b'0').collect();
    nibbles.push(0x0c);
    let mut out = [0u8; 8];
    for (i, pair) in nibbles.chunks(2).enumerate() {
        out[i] = pair[0] << 4 | pair[1];
    }
    out
}

/// Where `SSTATE` carries the unit's creation time (spec BGR-6).
const SSTATE_CREATED: usize = 406;

/// Builds `SSTATE` (spec BGR-6). `created` is the unit's creation time in
/// seconds since the Unix epoch.
///
/// The timestamp is not optional: ABAP copies `SSTATE` into the database
/// table `BGRFC_SRV_STATE`, and the template's zeros there are not a packed
/// number, so the ship dies in `SET_SERVER_STATE` with SQL code -10802
/// ("Invalid numeric value ... DECIMAL") after the container was read (BGR-5).
pub fn build_sstate(
    unit_id: &[u8; 16],
    queued: bool,
    identity: &ClientIdentity,
    attributes: &UnitAttributes,
    created: u64,
) -> Vec<u8> {
    let mut s = tpl::SSTATE.to_vec();
    s[0..16].copy_from_slice(unit_id);
    s[SSTATE_CREATED..SSTATE_CREATED + 8].copy_from_slice(&packed_timestamp(created));
    s[16..20].copy_from_slice(if queued {
        &KIND_QUEUED
    } else {
        &KIND_TRANSACTIONAL
    });
    put_text(&mut s, 20, 32, &identity.sap_host);
    put_unit(&mut s, 172, abap_flag(attributes.lock));
    put_unit(&mut s, 254, abap_flag(attributes.no_commit_check));
    if let Some(v) = &attributes.client {
        put_text(&mut s, 256, 3, v);
    }
    if let Some(v) = &attributes.user {
        put_text(&mut s, 262, 12, v);
    }
    if let Some(v) = &attributes.t_code {
        put_text(&mut s, 286, 20, v);
    }
    put_text(
        &mut s,
        326,
        40,
        attributes.program.as_deref().unwrap_or(&identity.program),
    );
    put_text(&mut s, 414, 32, &identity.client_host);
    s
}

/// Builds `SUPPORTABILITY_INFO` (spec BGR-6).
pub fn build_supportability(
    unit_id: &[u8; 16],
    queued: bool,
    attributes: &UnitAttributes,
) -> Vec<u8> {
    let mut s = tpl::SUPPORTABILITY_INFO.to_vec();
    s[0..16].copy_from_slice(unit_id);
    s[96..100].copy_from_slice(if queued {
        &KIND_QUEUED
    } else {
        &KIND_TRANSACTIONAL
    });
    put_unit(&mut s, 100, abap_flag(attributes.kernel_trace));
    put_unit(&mut s, 102, abap_flag(attributes.sat_trace));
    put_unit(&mut s, 104, abap_flag(attributes.unit_history));
    s
}
