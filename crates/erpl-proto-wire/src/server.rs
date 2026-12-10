//! Registering an RFC server with a gateway.
//!
//! See `docs/spec/13-server.md`.
//!
//! A registered server is the inverse of a client: instead of connecting to a
//! system to call it, the program attaches to a gateway under a **program ID**
//! and waits for the system to call *it*. `erpl-rev` is built on this.
//!
//! Registration is three records, and the gateway's answer is the fourth.

use crate::appc::APPC_HEADER_LEN;
use crate::templates::ROUTING_HANDSHAKE;

/// Routing-frame type for a registration, where a client connection sends
/// `0x03`.
const REGISTER_TYPE: u8 = 0x0b;

// Field offsets in the routing frame, shared with a client's handshake.
const NAME: (usize, usize) = (10, 20);
const CODEPAGE: (usize, usize) = (20, 24);
const HOST: (usize, usize) = (30, 38);
const PROGRAM: (usize, usize) = (38, 46);
/// Offset of the client's IP address, as four raw octets.
const ADDRESS: (usize, usize) = (2, 6);

/// Width of each NUL-terminated, blank-padded field in the attach block.
const BLOCK_FIELD: usize = 128;
/// Total size of the attach block.
pub const ATTACH_BLOCK_LEN: usize = 512;
/// Offset of the program ID within the attach block.
const BLOCK_PROGRAM: usize = 128;

/// APPC function code that carries a registration request and its answer.
///
/// It carries the *re-arm* too: after a call the server sends this same record
/// again, byte for byte, to say it is free (spec SRV-9).
pub const REGISTER_FUNCTION: u8 = 0xd1;

/// APPC function code releasing a finished conversation (spec SRV-9).
pub const RELEASE_FUNCTION: u8 = 0xd2;

/// APPC function code detaching the program ID from the gateway (spec SRV-9).
pub const DEREGISTER_FUNCTION: u8 = 0xd0;

/// APPC function of a record continuing an inbound request (spec SRV-10).
///
/// The same code the client path calls `DataLast`, but it does not mean last
/// here: *every* continuation carries it, including the ones with more to
/// follow. What ends the request is the flag at [`FINAL_FRAGMENT`], not the
/// function code.
pub const REQUEST_CONTINUATION: u8 = 0x09;

/// Payload length of a server-side record, big-endian (spec SRV-10).
///
/// Not offset 48, which is where a *reply* writes its length: an inbound record
/// puts 28000 there on a full fragment and 0x8500 on the last one, so reading
/// the length from 48 gives 28000 bytes of a 10450-byte final fragment.
const RECORD_PAYLOAD_LENGTH: (usize, usize) = (56, 60);

/// Whether this is the last record of the request, big-endian (spec SRV-10).
const FINAL_FRAGMENT: (usize, usize) = (60, 64);

/// The application data one inbound record carries.
///
/// Bounded by the declared length rather than by the end of the frame: the two
/// agree in every capture, and trusting the frame instead would hand a decoder
/// whatever padding a future kernel appends.
pub fn record_payload(frame: &[u8]) -> &[u8] {
    let Some(header) = frame.get(..APPC_HEADER_LEN) else {
        return &[];
    };
    let declared = u32::from_be_bytes([
        header[RECORD_PAYLOAD_LENGTH.0],
        header[RECORD_PAYLOAD_LENGTH.0 + 1],
        header[RECORD_PAYLOAD_LENGTH.0 + 2],
        header[RECORD_PAYLOAD_LENGTH.1 - 1],
    ]) as usize;
    let body = &frame[APPC_HEADER_LEN..];
    // A declared length longer than the frame is a malformed record; taking
    // what is there beats panicking on a slice, and the reassembly loop will
    // then fail on the missing final flag rather than silently truncating.
    &body[..declared.min(body.len())]
}

/// The payload length a record declares, or `None` if it is too short to
/// carry a header at all.
///
/// Exists so the offset lives in one place. It is *not* the same field as the
/// one a reply is built with (`server_templates::PAYLOAD_LENGTH_OFFSET`, 48):
/// an inbound record declares its length at 56, and reading an incoming frame
/// at the outgoing offset yields a plausible large number rather than an
/// obvious mistake.
pub fn declared_payload_len(frame: &[u8]) -> Option<usize> {
    let header = frame.get(..APPC_HEADER_LEN)?;
    Some(u32::from_be_bytes([
        header[RECORD_PAYLOAD_LENGTH.0],
        header[RECORD_PAYLOAD_LENGTH.0 + 1],
        header[RECORD_PAYLOAD_LENGTH.0 + 2],
        header[RECORD_PAYLOAD_LENGTH.1 - 1],
    ]) as usize)
}

/// Whether a record ends the request it belongs to (spec SRV-10).
pub fn is_final_fragment(frame: &[u8]) -> bool {
    frame
        .get(FINAL_FRAGMENT.0..FINAL_FRAGMENT.1)
        .map(|flag| flag != [0, 0, 0, 0])
        .unwrap_or(true)
}

/// The handle a server invents for its own registration (spec SRV-9).
///
/// It appears where an APPC header carries a conversation ID, but no
/// conversation exists yet at registration time. The gateway never sends one
/// back and never validates it: the reference implementation writes
/// `H0000002` and we write `H0000001`, and A4H accepts both. What matters is
/// that registration, re-arm and deregistration all use the *same* value, so
/// the gateway can tell the three records refer to one registration.
pub const REGISTRATION_HANDLE: [u8; 8] = *b"H0000001";

/// Offset of the conversation ID within an APPC header (spec APPC-3).
const CONVERSATION: (usize, usize) = (40, 48);
/// Trailer, whose last two bytes say what the record addresses.
const TRAILER: (usize, usize) = (76, 80);

/// The header every registration-lifetime record shares.
///
/// All four records -- register, re-arm, release, deregister -- are the same
/// 80-byte APPC header. They differ in exactly three places: the function
/// byte, the conversation field, and the trailer.
fn session_header(function: u8) -> [u8; APPC_HEADER_LEN] {
    let mut record = [0u8; APPC_HEADER_LEN];
    record[0] = 0x06;
    record[1] = function;
    record[2] = 0x07;
    record[4] = 0xff;
    record[5] = 0xff;
    record[30] = 0x01;
    record[51] = 0x50;
    record
}

/// Builds a record that addresses the registration itself.
///
/// Used for `0xd1` (register, and the identical re-arm) and `0xd0`
/// (deregister). Both carry [`REGISTRATION_HANDLE`] where a conversation ID
/// would go, and a trailer of four `0xff`.
pub fn build_registration_record(function: u8) -> [u8; APPC_HEADER_LEN] {
    let mut record = session_header(function);
    record[CONVERSATION.0..CONVERSATION.1].copy_from_slice(&REGISTRATION_HANDLE);
    record[TRAILER.0..TRAILER.1].copy_from_slice(&[0xff, 0xff, 0xff, 0xff]);
    record
}

/// Builds the `0xd2` record that releases a finished conversation.
///
/// Unlike the registration records this one names the *call* that just ended,
/// and its trailer ends `0xffff 0x0004` rather than four `0xff` -- the same
/// trailer every other conversation-bearing record carries.
pub fn build_release_record(conversation: &[u8; 8]) -> [u8; APPC_HEADER_LEN] {
    let mut record = session_header(RELEASE_FUNCTION);
    record[CONVERSATION.0..CONVERSATION.1].copy_from_slice(conversation);
    record[TRAILER.0..TRAILER.1].copy_from_slice(&[0xff, 0xff, 0x00, 0x04]);
    record
}

/// Eyecatcher the gateway puts in front of a refusal.
pub const ERROR_MARKER: &[u8] = b"*ERR*";

/// Builds the routing frame that opens a registration.
///
/// It is the client's handshake frame with a different type byte and the
/// program ID in place of the program name. The name field holds nine
/// characters and a NUL, so a longer program ID is truncated here exactly as
/// the reference implementation truncates it — the gateway matches on the
/// *full* ID from the attach block, so this is a label rather than the
/// identity.
pub fn build_routing_frame(program_id: &str, host: &str, address: [u8; 4]) -> [u8; 64] {
    let mut frame = ROUTING_HANDSHAKE;
    frame[1] = REGISTER_TYPE;
    frame[ADDRESS.0..ADDRESS.1].copy_from_slice(&address);
    put_nul_terminated(&mut frame[NAME.0..NAME.1], program_id);
    put_blank_padded(&mut frame[HOST.0..HOST.1], host);
    put_blank_padded(&mut frame[PROGRAM.0..PROGRAM.1], program_id);
    // The codepage offer is the reference implementation's 1100, and changing
    // it to 4103 was tried: it makes no difference to how ABAP encodes the
    // calls it sends. That is decided by the *destination's* Unicode flag, not
    // by what the server announces here (spec SRV-7).
    debug_assert_eq!(&frame[CODEPAGE.0..CODEPAGE.1], b"1100");
    frame
}

/// Builds the 512-byte block that names the host and the program ID.
///
/// Two 128-byte fields, each NUL-terminated and then blank-padded, followed by
/// 256 bytes the reference implementation leaves blank. This block carries the
/// **untruncated** program ID, which is what the gateway's `reginfo` matches.
pub fn build_attach_block(program_id: &str, host: &str) -> [u8; ATTACH_BLOCK_LEN] {
    let mut block = [b' '; ATTACH_BLOCK_LEN];
    put_nul_terminated(&mut block[..BLOCK_FIELD], host);
    put_nul_terminated(&mut block[BLOCK_PROGRAM..BLOCK_PROGRAM + BLOCK_FIELD], program_id);
    block
}

/// What a gateway answered a registration with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisterOutcome {
    /// The gateway accepted the program ID.
    Accepted,
    /// It refused, with the text it gave.
    ///
    /// The text is the useful part: `registration of tp X from host Y not
    /// allowed` means a missing `reginfo` entry and nothing else.
    Refused(String),
    /// Something else came back.
    ///
    /// Not folded into `Accepted`. Acceptance is *no* payload, so a payload we
    /// cannot read is an unknown state, and calling it success would leave a
    /// program believing it was attached to a gateway that never agreed.
    Unrecognised(Vec<u8>),
}

/// Reads the gateway's answer to a registration.
///
/// A refusal is `*ERR*`, a NUL, a one-character severity, a NUL, and then the
/// message. An acceptance carries no payload at all, so "no data" is success
/// rather than a truncated reply — the opposite of the convention everywhere
/// else in this protocol, where an empty record means a malformed request.
pub fn parse_register_reply(data: &[u8]) -> RegisterOutcome {
    let Some(position) = find(data, ERROR_MARKER) else {
        return if data.iter().all(|&b| b == 0) {
            RegisterOutcome::Accepted
        } else {
            RegisterOutcome::Unrecognised(data.to_vec())
        };
    };
    let text = &data[position + ERROR_MARKER.len()..];
    // Skip the NUL-separated severity field.
    let message = text
        .split(|&b| b == 0)
        .find(|part| part.len() > 1)
        .unwrap_or(b"");
    RegisterOutcome::Refused(
        String::from_utf8_lossy(message)
            .trim()
            .trim_end_matches('\0')
            .to_string(),
    )
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Writes a value, then a NUL, blank-padding the rest.
fn put_nul_terminated(field: &mut [u8], value: &str) {
    field.fill(b' ');
    let room = field.len().saturating_sub(1);
    let len = truncation_point(value, room);
    field[..len].copy_from_slice(&value.as_bytes()[..len]);
    field[len] = 0;
}

/// Writes a value blank-padded, with no terminator.
fn put_blank_padded(field: &mut [u8], value: &str) {
    field.fill(b' ');
    let len = truncation_point(value, field.len());
    field[..len].copy_from_slice(&value.as_bytes()[..len]);
}

/// Largest length not exceeding `room` that lands on a character boundary.
///
/// These fields are ASCII in every practical case, but cutting a multi-byte
/// character in half would put a partial UTF-8 sequence on the wire, and the
/// gateway logs the program ID it received.
fn truncation_point(value: &str, room: usize) -> usize {
    if value.len() <= room {
        return value.len();
    }
    let mut len = room;
    while len > 0 && !value.is_char_boundary(len) {
        len -= 1;
    }
    len
}

/// A call arriving from an SAP system.
///
/// The request is an RFC_PRO field sequence, but in **ASCII** rather than
/// UTF-16: it arrives before any codepage negotiation, exactly as a client's
/// logon record does (spec PRO-6). Decoding it as UTF-16 yields CJK mojibake
/// that still looks like data.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundCall {
    /// The ABAP function the system is calling.
    pub function: String,
    /// The destination it called through.
    pub destination: String,
    pub user: String,
    pub client: String,
    pub system_id: String,
    pub caller_host: String,
    /// The ABAP program that placed the call.
    pub program: String,
    /// Import parameters, as name and raw value.
    ///
    /// Values are the caller's bytes: a server that knows the interface can
    /// decode them, and one that does not can still pass them on.
    pub imports: Vec<(String, Vec<u8>)>,
    /// Table parameters the caller sent.
    pub tables: Vec<InboundTable>,
    /// Exports the caller asked for.
    ///
    /// A reply that names anything else is ignored, and one that omits a
    /// requested export leaves the ABAP variable initial — so this is the list
    /// a handler is expected to fill.
    pub requested_outputs: Vec<String>,
}

/// A table parameter arriving with a call.
///
/// Rows are the caller's bytes in the caller's own layout, which is **not** the
/// one a reply uses: a request arrives in the single-byte representation, so an
/// RFCTEST row is 143 bytes here and 264 in the answer. Decoding a request row
/// with a structure description derived from the Unicode layout reads every
/// field from the wrong offset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InboundTable {
    pub name: String,
    /// Row width the caller declared.
    pub row_bytes: usize,
    pub rows: Vec<Vec<u8>>,
    /// Set when the header was too short to state a row width, so the rows
    /// cannot be split. Reported rather than left looking like a table with
    /// rows of width zero.
    pub malformed_header: bool,
}

// Field tags in an inbound request. Shared with a client's logon record, where
// they carry the same meanings in the other direction.
const TAG_FUNCTION: u16 = 0x0102;
const TAG_DESTINATION: u16 = 0x0006;
const TAG_USER: u16 = 0x0111;
const TAG_CLIENT: u16 = 0x0114;
const TAG_SYSTEM_ID: u16 = 0x0003;
const TAG_HOST: u16 = 0x0002;
const TAG_PROGRAM: u16 = 0x0130;
const TAG_REQUESTED_OUTPUT: u16 = 0x0205;
const TAG_PARAMETER_NAME: u16 = 0x0201;
const TAG_PARAMETER_VALUE: u16 = 0x0203;
const TAG_TABLE_NAME: u16 = 0x0301;
const TAG_TABLE_HEADER: u16 = 0x0302;
const TAG_TABLE_CONTENT: u16 = 0x0303;

impl InboundCall {
    /// An import parameter's raw bytes.
    pub fn import(&self, name: &str) -> Option<&[u8]> {
        self.imports
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, value)| value.as_slice())
    }

    /// An import decoded against the type the caller declared it as.
    ///
    /// Requests are encoded for the *destination's* Unicode setting, not for
    /// the server's, so this uses the inbound rules: single-byte text, UTF-8
    /// strings, raw bytes, little-endian numbers.
    pub fn import_as(
        &self,
        name: &str,
        ty: crate::types::RfcType,
    ) -> Option<Result<crate::types::RfcValue, crate::types::ValueError>> {
        self.import(name)
            .map(|bytes| crate::types::decode_inbound_value(bytes, ty))
    }

    /// A table parameter by name.
    pub fn table(&self, name: &str) -> Option<&InboundTable> {
        self.tables.iter().find(|t| t.name == name)
    }
}

/// Reads an inbound request into the call it describes.
pub fn parse_inbound_call(fields: &[crate::cpic::Field<'_>]) -> InboundCall {
    let mut call = InboundCall::default();
    let mut pending: Option<String> = None;
    for field in fields {
        let text = || String::from_utf8_lossy(field.value).trim().to_string();
        match field.tag.0 {
            TAG_FUNCTION => call.function = text(),
            TAG_DESTINATION => call.destination = text(),
            TAG_USER => call.user = text(),
            TAG_CLIENT => call.client = text(),
            TAG_SYSTEM_ID => call.system_id = text(),
            TAG_HOST => call.caller_host = text(),
            // The program appears twice: the calling ABAP program and, later,
            // the function group. The first is the useful one.
            TAG_PROGRAM if call.program.is_empty() => call.program = text(),
            TAG_REQUESTED_OUTPUT => call.requested_outputs.push(text()),
            TAG_PARAMETER_NAME => pending = Some(text()),
            // A value belongs to the name before it; a value with no name is
            // dropped rather than guessed at.
            TAG_PARAMETER_VALUE => {
                if let Some(name) = pending.take() {
                    call.imports.push((name, field.value.to_vec()));
                }
            }
            TAG_TABLE_NAME => call.tables.push(InboundTable {
                name: text(),
                ..Default::default()
            }),
            TAG_TABLE_HEADER => {
                if let Some(table) = call.tables.last_mut() {
                    if field.value.len() >= 4 {
                        table.row_bytes = u32::from_be_bytes([
                            field.value[0],
                            field.value[1],
                            field.value[2],
                            field.value[3],
                        ]) as usize;
                    } else {
                        // Leaving the width at zero would make the rows look
                        // decodable against whatever layout a caller guessed.
                        table.malformed_header = true;
                    }
                }
            }
            TAG_TABLE_CONTENT => {
                if let Some(table) = call.tables.last_mut() {
                    table.rows.push(field.value.to_vec());
                }
            }
            _ => {}
        }
    }
    call
}

#[cfg(test)]
mod register_reply_tests {
    use super::*;

    /// The payload of a call announcement that reached a4h's gateway *during*
    /// registration, captured from `live_server`. Nine bytes of preamble, the
    /// conversation ID twice, sixteen bytes of gateway state, then the peer
    /// address `ac 11 00 02` — 172.17.0.2, the container.
    const CALL_ANNOUNCEMENT_PAYLOAD: &[u8] = &[
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, b'6', b'A', b'7', b'A', b'D',
        b'C', b'F', b'E', b'6', b'A', b'7', b'A', b'D', b'C', b'F', b'E', 0x6a, 0x8c, 0xdb,
        0x53, 0x64, 0xfa, 0x0c, 0xca, 0xe1, 0x00, 0x00, 0x00, 0xac, 0x11, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00,
    ];

    /// This is the point: an announcement is *not* classifiable as a
    /// registration answer, and never will be. The gateway dispatches to a
    /// program ID as soon as something is waiting for it, so this can arrive
    /// in place of any acknowledgement — which means the caller must decide
    /// from the record's APPC function byte before consulting this parser at
    /// all. `RegisteredServer::register` does; before it did, a server that
    /// registered while a call was pending failed outright with these
    /// forty-five bytes reported as an unrecognised answer.
    #[test]
    fn a_call_announcement_is_not_a_registration_answer() {
        assert!(matches!(
            parse_register_reply(CALL_ANNOUNCEMENT_PAYLOAD),
            RegisterOutcome::Unrecognised(_)
        ));
    }

    /// Silence and all-zeros both mean accepted; a refusal names itself.
    #[test]
    fn the_two_answers_the_gateway_does_give() {
        assert!(matches!(
            parse_register_reply(&[0, 0, 0, 0]),
            RegisterOutcome::Accepted
        ));
        let refused = b"*ERR*\x001\x00registration of tp SAPRFC_TEST not allowed\x00";
        match parse_register_reply(refused) {
            RegisterOutcome::Refused(message) => {
                assert!(message.contains("SAPRFC_TEST"), "{message}");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod payload_length_tests {
    use super::*;

    fn frame(declared: u32, body: usize) -> Vec<u8> {
        let mut f = vec![0u8; APPC_HEADER_LEN + body];
        f[RECORD_PAYLOAD_LENGTH.0..RECORD_PAYLOAD_LENGTH.1]
            .copy_from_slice(&declared.to_be_bytes());
        f
    }

    /// The offset that matters. An inbound record declares its length at 56;
    /// a reply is *built* with the length at 48. Reading an inbound frame at
    /// the outgoing offset yields a plausible large number rather than an
    /// obvious mistake -- it produced 34048 from an 874-byte frame, and only a
    /// live test caught it.
    #[test]
    fn the_declared_length_is_read_from_the_inbound_offset() {
        assert_eq!(declared_payload_len(&frame(874, 874)), Some(874));
        assert_ne!(
            RECORD_PAYLOAD_LENGTH.0,
            crate::server_templates::PAYLOAD_LENGTH_OFFSET,
            "the inbound and outbound length fields are different fields"
        );
    }

    /// Too short to hold a header is not "a zero-length payload".
    #[test]
    fn a_frame_too_short_for_a_header_has_no_declared_length() {
        assert_eq!(declared_payload_len(&[0x06, 0x03]), None);
        assert_eq!(declared_payload_len(&[]), None);
    }

    /// `is_final_fragment` answers `true` for a frame too short to hold the
    /// flag, which is why a caller must length-check before trusting it: a
    /// two-byte frame whose second byte is the continuation code would
    /// otherwise end reassembly as though the request were complete.
    #[test]
    fn a_short_frame_reports_final_which_is_why_length_is_checked_first() {
        assert!(is_final_fragment(&[0x06, 0x09]));
        assert_eq!(declared_payload_len(&[0x06, 0x09]), None);
    }
}
