//! WebSocket (RFC 6455) codec for WebSocket RFC (wsRFC).
//!
//! See `docs/spec/18-wsrfc.md`. wsRFC carries RFC_PRO records as binary
//! WebSocket messages over TLS. This module is sans-IO: it frames and deframes
//! bytes and builds/parses the HTTP/1.1 upgrade, but performs no I/O and holds
//! no TLS — a transport drives it. The RFC_PRO payload inside a message is read
//! by [`crate::cpic::ProReader`], unchanged from classic.
//!
//! Only what wsRFC needs is implemented: binary/close/ping/pong opcodes,
//! client-side masking (spec WS-3: client frames are masked), and continuation
//! reassembly. Extensions and permessage-deflate are not used by wsRFC.

use core::fmt;

/// The WebSocket subprotocol wsRFC negotiates (spec WS-2).
pub const SUBPROTOCOL: &str = "rfc.sap.com";
/// The RFC 6455 GUID appended to the client key to form the accept value.
const ACCEPT_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// WebSocket opcode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpCode {
    Continuation,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Other(u8),
}

impl OpCode {
    fn from(v: u8) -> OpCode {
        match v {
            0x0 => OpCode::Continuation,
            0x1 => OpCode::Text,
            0x2 => OpCode::Binary,
            0x8 => OpCode::Close,
            0x9 => OpCode::Ping,
            0xa => OpCode::Pong,
            other => OpCode::Other(other),
        }
    }
    fn code(self) -> u8 {
        match self {
            OpCode::Continuation => 0x0,
            OpCode::Text => 0x1,
            OpCode::Binary => 0x2,
            OpCode::Close => 0x8,
            OpCode::Ping => 0x9,
            OpCode::Pong => 0xa,
            OpCode::Other(v) => v,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WsError {
    /// Not enough bytes yet for a whole frame header or payload.
    Incomplete,
    /// A reserved/unsupported length or a payload larger than the budget.
    TooLarge { len: u64 },
    /// A continuation arrived with no preceding data frame, or a data frame
    /// arrived mid-fragmentation.
    BadFragmentation,
    /// The upgrade response was not `101` or lacked a matching accept.
    BadUpgrade,
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WsError::Incomplete => write!(f, "incomplete WebSocket frame"),
            WsError::TooLarge { len } => write!(f, "WebSocket payload of {len} bytes exceeds the budget"),
            WsError::BadFragmentation => write!(f, "WebSocket continuation without a start frame"),
            WsError::BadUpgrade => write!(f, "WebSocket upgrade was refused"),
        }
    }
}

impl std::error::Error for WsError {}

/// A decoded frame borrowed from the input buffer.
#[derive(Debug)]
pub struct Frame<'a> {
    pub fin: bool,
    pub opcode: OpCode,
    pub payload: &'a [u8],
    /// Total bytes this frame consumed from the buffer.
    pub consumed: usize,
}

/// Default ceiling on a single message, mirroring the wire crate's other
/// budgets: a hostile peer must not force an unbounded allocation.
pub const DEFAULT_MAX_MESSAGE: usize = 128 * 1024 * 1024;

/// Encodes one frame. `mask` masks the payload (RFC 6455 requires client→server
/// frames to be masked); pass `None` for server frames.
pub fn encode(opcode: OpCode, fin: bool, payload: &[u8], mask: Option<[u8; 4]>, out: &mut Vec<u8>) {
    let b0 = (if fin { 0x80 } else { 0 }) | opcode.code();
    out.push(b0);
    let masked_bit = if mask.is_some() { 0x80 } else { 0 };
    let n = payload.len();
    if n < 126 {
        out.push(masked_bit | n as u8);
    } else if n <= u16::MAX as usize {
        out.push(masked_bit | 126);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(masked_bit | 127);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
        }
        None => out.extend_from_slice(payload),
    }
}

/// Decodes one frame from the front of `buf`, unmasking in place into a returned
/// owned payload only when masked. Returns `Incomplete` if the buffer does not
/// yet hold the whole frame.
pub fn decode(buf: &[u8], max_message: usize) -> Result<(bool, OpCode, Vec<u8>, usize), WsError> {
    if buf.len() < 2 {
        return Err(WsError::Incomplete);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    let opcode = OpCode::from(b0 & 0x0f);
    let masked = b1 & 0x80 != 0;
    let mut off = 2usize;
    let len = match b1 & 0x7f {
        126 => {
            if buf.len() < off + 2 {
                return Err(WsError::Incomplete);
            }
            let l = u16::from_be_bytes([buf[off], buf[off + 1]]) as u64;
            off += 2;
            l
        }
        127 => {
            if buf.len() < off + 8 {
                return Err(WsError::Incomplete);
            }
            let l = u64::from_be_bytes(buf[off..off + 8].try_into().unwrap());
            off += 8;
            l
        }
        n => n as u64,
    };
    if len > max_message as u64 {
        return Err(WsError::TooLarge { len });
    }
    let len = len as usize;
    let mask = if masked {
        if buf.len() < off + 4 {
            return Err(WsError::Incomplete);
        }
        let m = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < off + len {
        return Err(WsError::Incomplete);
    }
    let raw = &buf[off..off + len];
    let payload = match mask {
        Some(key) => raw.iter().enumerate().map(|(i, b)| b ^ key[i & 3]).collect(),
        None => raw.to_vec(),
    };
    Ok((fin, opcode, payload, off + len))
}

/// Reassembles fragmented WebSocket messages, yielding complete application
/// messages (Binary/Text). Control frames (Ping/Close) are surfaced separately
/// so the transport can answer them.
#[derive(Default)]
pub struct Reassembler {
    partial: Vec<u8>,
    partial_op: Option<OpCode>,
    max_message: usize,
}

/// What one decoded frame produced.
#[derive(Debug)]
pub enum Event {
    /// A complete application message.
    Message(Vec<u8>),
    /// A control frame the transport should handle (Ping/Pong/Close).
    Control(OpCode, Vec<u8>),
    /// The buffer holds only part of a frame; feed more bytes.
    NeedMore,
}

impl Reassembler {
    pub fn new() -> Self {
        Reassembler { partial: Vec::new(), partial_op: None, max_message: DEFAULT_MAX_MESSAGE }
    }

    pub fn with_max_message(mut self, max: usize) -> Self {
        self.max_message = max;
        self
    }

    /// Decodes one frame from the front of `buf`; returns the event and how many
    /// bytes to drop from `buf`. `Ok((Event::NeedMore, 0))` means wait for more.
    pub fn push(&mut self, buf: &[u8]) -> Result<(Event, usize), WsError> {
        match decode(buf, self.max_message) {
            Err(WsError::Incomplete) => Ok((Event::NeedMore, 0)),
            Err(e) => Err(e),
            Ok((fin, opcode, payload, consumed)) => match opcode {
                OpCode::Close | OpCode::Ping | OpCode::Pong => {
                    Ok((Event::Control(opcode, payload), consumed))
                }
                OpCode::Binary | OpCode::Text => {
                    if self.partial_op.is_some() {
                        return Err(WsError::BadFragmentation);
                    }
                    if fin {
                        Ok((Event::Message(payload), consumed))
                    } else {
                        self.partial = payload;
                        self.partial_op = Some(opcode);
                        Ok((Event::NeedMore, consumed))
                    }
                }
                OpCode::Continuation => {
                    if self.partial_op.is_none() {
                        return Err(WsError::BadFragmentation);
                    }
                    if self.partial.len() + payload.len() > self.max_message {
                        return Err(WsError::TooLarge {
                            len: (self.partial.len() + payload.len()) as u64,
                        });
                    }
                    self.partial.extend_from_slice(&payload);
                    if fin {
                        self.partial_op = None;
                        Ok((Event::Message(core::mem::take(&mut self.partial)), consumed))
                    } else {
                        Ok((Event::NeedMore, consumed))
                    }
                }
                OpCode::Other(_) => Ok((Event::Control(opcode, payload), consumed)),
            },
        }
    }
}

/// Builds the HTTP/1.1 upgrade request wsRFC sends (spec WS-2). `key` is a
/// 16-byte nonce, base64-encoded by the caller.
pub fn upgrade_request(host: &str, path: &str, key_b64: &str, client: &str, language: &str) -> String {
    upgrade_request_auth(host, path, key_b64, client, language, None)
}

/// As [`upgrade_request`], optionally adding an `authorization: Basic …` header
/// (a4h authenticates the ICF user this way; see spec WS-6).
pub fn upgrade_request_auth(
    host: &str,
    path: &str,
    key_b64: &str,
    client: &str,
    language: &str,
    basic_auth_b64: Option<&str>,
) -> String {
    let auth = match basic_auth_b64 {
        Some(tok) => format!("authorization: Basic {tok}\r\n"),
        None => String::new(),
    };
    format!(
        "GET {path} HTTP/1.1\r\n\
         host: {host}\r\n\
         {auth}\
         sec-websocket-protocol: {SUBPROTOCOL}\r\n\
         sap-rfc-options: rfc-delta=off\r\n\
         sap-client: {client}\r\n\
         sap-language: {language}\r\n\
         sap-rfc-subtype: sync\r\n\
         sap-rfcpro-suppvers: 5-5\r\n\
         sap-rfcser-suppvers: 2-3\r\n\
         upgrade: websocket\r\n\
         connection: Upgrade\r\n\
         sec-websocket-version: 13\r\n\
         sec-websocket-key: {key_b64}\r\n\r\n"
    )
}

/// Browser-equivalent upgrade request: **only** the subprotocol and the standard
/// RFC 6455 headers, with no `sap-*` headers at all — because the browser
/// `WebSocket` API cannot set custom request headers. This is the Phase-0 probe
/// for the WASM plan (`docs/plan-wsrfc-wasm.md`): if the ICM completes the
/// upgrade from this and then accepts a normal RFC_PRO logon record, a
/// browser-only wsRFC client is feasible; if it demands the `sap-*` headers, it
/// is not (without a relay).
pub fn upgrade_request_minimal(host: &str, path: &str, key_b64: &str) -> String {
    format!(
        "GET {path} HTTP/1.1\r\n\
         host: {host}\r\n\
         sec-websocket-protocol: {SUBPROTOCOL}\r\n\
         upgrade: websocket\r\n\
         connection: Upgrade\r\n\
         sec-websocket-version: 13\r\n\
         sec-websocket-key: {key_b64}\r\n\r\n"
    )
}

/// The `Sec-WebSocket-Accept` a server must return for `key_b64`
/// (base64(sha1(key + GUID))). Lets a client validate the upgrade.
pub fn accept_for(key_b64: &str) -> String {
    let digest = sha1(format!("{key_b64}{ACCEPT_GUID}").as_bytes());
    base64_encode(&digest)
}

/// Parses the server's upgrade response. Returns the negotiated
/// `(sap-rfcprot-vers, sap-rfcser-vers)` on success.
pub fn parse_upgrade_response(head: &str, key_b64: &str) -> Result<(String, String), WsError> {
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap_or("");
    if !status.contains(" 101") {
        return Err(WsError::BadUpgrade);
    }
    let mut accept = None;
    let (mut prot, mut ser) = (String::new(), String::new());
    for line in lines {
        let (k, v) = match line.split_once(':') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => continue,
        };
        match k.as_str() {
            "sec-websocket-accept" => accept = Some(v),
            "sap-rfcprot-vers" => prot = v,
            "sap-rfcser-vers" => ser = v,
            _ => {}
        }
    }
    match accept {
        Some(a) if a == accept_for(key_b64) => Ok((prot, ser)),
        _ => Err(WsError::BadUpgrade),
    }
}

/// Base64-encodes bytes (e.g. a 16-byte WebSocket key). Public so a transport
/// can build the `Sec-WebSocket-Key` without its own base64 dependency.
pub fn base64_key(bytes: &[u8]) -> String {
    base64_encode(bytes)
}

/// Decodes standard-alphabet base64, ignoring ASCII whitespace. Returns `None`
/// on an invalid character or a truncated group. Public so the bindings can turn
/// a PEM certificate/key into DER without a base64 dependency.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut quad = [0u8; 4];
    let mut n = 0;
    let mut pad = 0;
    for &c in input.as_bytes() {
        if c.is_ascii_whitespace() {
            continue;
        }
        let v = if c == b'=' {
            pad += 1;
            0
        } else if pad > 0 {
            return None; // data after padding
        } else {
            val(c)?
        };
        quad[n] = v;
        n += 1;
        if n == 4 {
            out.push(quad[0] << 2 | quad[1] >> 4);
            if pad < 2 {
                out.push(quad[1] << 4 | quad[2] >> 2);
            }
            if pad < 1 {
                out.push(quad[2] << 6 | quad[3]);
            }
            n = 0;
        }
    }
    if n != 0 {
        return None; // truncated group
    }
    Some(out)
}

/// Extracts the DER body of the first PEM block from `pem` (the base64 between
/// `-----BEGIN …-----` and `-----END …-----`). Returns `None` if the input is
/// not PEM, so a caller can fall back to treating it as raw DER.
pub fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let start = pem.find("-----BEGIN")?;
    let after_header = pem[start..].find('\n')? + start + 1;
    let end = pem[after_header..].find("-----END")? + after_header;
    base64_decode(&pem[after_header..end])
}

// --- small self-contained SHA-1 + base64, to keep the crate dependency-free ---

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let ml = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&ml.to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            *word = u32::from_be_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let t = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
