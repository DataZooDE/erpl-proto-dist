//! APPC / CPI-C record layer.
//!
//! See `docs/spec/02-appc.md`.
//!
//! The header is 80 bytes, of which we currently understand a handful of
//! fields. Rather than model it as a struct of named fields — which would force
//! us to invent meanings for bytes we have not characterised, and to zero them
//! on encode — the raw header is carried verbatim and accessors interpret the
//! parts we have evidence for. Re-encoding is therefore byte-exact even for
//! records we only partly understand, which is what lets the tracing proxy
//! forward traffic faithfully while still annotating what it recognises.

use core::fmt;

/// The APPC protocol version observed on every record.
pub const APPC_VERSION: u8 = 0x06;

/// Fixed record header size (spec APPC-1).
pub const APPC_HEADER_LEN: usize = 80;

/// Offset of the 8-character ASCII conversation ID (spec APPC-3).
const CONVERSATION_ID_OFFSET: usize = 40;
const CONVERSATION_ID_LEN: usize = 8;

/// Largest application payload one APPC record carries (spec APPC-6).
///
/// The server splits its replies here, and requires the same of a client: a
/// larger record is not rejected with a diagnostic but by closing the
/// connection, which reads like a network fault rather than a protocol one.
pub const MAX_FRAGMENT_BYTES: usize = 28_000;

/// Splits application data into fragments, as [`MAX_FRAGMENT_BYTES`] requires.
///
/// A send that fits one record is left alone. A larger one becomes several
/// `0x08` fragment records followed by an empty `0x09` record — which is *not*
/// the rule replies follow, where full fragments are `0xcb` and the last one
/// carries data as `0x09`. Assuming the inbound rule applies outbound produces
/// a reply the client cannot parse.
pub fn fragments(data: &[u8]) -> Vec<&[u8]> {
    if data.len() <= MAX_FRAGMENT_BYTES {
        return vec![data];
    }
    data.chunks(MAX_FRAGMENT_BYTES).collect()
}

/// APPC function codes (spec APPC-2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppcFunction {
    Initialize,
    Allocate,
    Deallocate,
    SetPartnerLuName,
    /// Carries RFC application data in either direction.
    Data,
    /// Carries the FINAL fragment of a segmented reply (spec APPC-6).
    ///
    /// Application data is split at 28000 bytes: full fragments arrive as
    /// `Data`, and the remainder as this. Treating it as an unexpected record
    /// truncates every reply larger than one fragment.
    DataLast,
    /// Cancels the call currently in flight (spec CAN-1).
    ///
    /// Sent on the conversation's own socket while another thread is blocked
    /// reading it — TCP is full-duplex, and no second connection is involved.
    Cancel,
    /// The server's answer to a `Cancel`, delivered to whoever is blocked in
    /// the read. The conversation is over once it arrives.
    Canceled,
    /// Any code we have not characterised. Preserved so that traffic from
    /// unexplored parts of the protocol can still be parsed and forwarded.
    Unknown(u8),
}

impl AppcFunction {
    /// Whether this record carries application data.
    pub fn carries_data(self) -> bool {
        matches!(self, AppcFunction::Data | AppcFunction::DataLast)
    }

    pub fn from_code(code: u8) -> Self {
        match code {
            0x01 => AppcFunction::Initialize,
            0x05 => AppcFunction::Allocate,
            0x0b => AppcFunction::Deallocate,
            0x0f => AppcFunction::SetPartnerLuName,
            0x09 => AppcFunction::DataLast,
            0xcb => AppcFunction::Data,
            0xd5 => AppcFunction::Cancel,
            0xd6 => AppcFunction::Canceled,
            other => AppcFunction::Unknown(other),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            AppcFunction::Initialize => 0x01,
            AppcFunction::Allocate => 0x05,
            AppcFunction::Deallocate => 0x0b,
            AppcFunction::Cancel => 0xd5,
            AppcFunction::Canceled => 0xd6,
            AppcFunction::SetPartnerLuName => 0x0f,
            AppcFunction::Data => 0xcb,
            AppcFunction::DataLast => 0x09,
            AppcFunction::Unknown(code) => code,
        }
    }
}

impl fmt::Display for AppcFunction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppcFunction::Initialize => write!(f, "Initialize"),
            AppcFunction::Allocate => write!(f, "Allocate"),
            AppcFunction::Deallocate => write!(f, "Deallocate"),
            AppcFunction::SetPartnerLuName => write!(f, "SetPartnerLuName"),
            AppcFunction::Data => write!(f, "Data"),
            AppcFunction::DataLast => write!(f, "DataLast"),
            AppcFunction::Cancel => write!(f, "Cancel"),
            AppcFunction::Canceled => write!(f, "Canceled"),
            AppcFunction::Unknown(code) => write!(f, "Unknown(0x{code:02x})"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppcError {
    TooShort { got: usize, need: usize },
    UnexpectedVersion { got: u8, expected: u8 },
}

impl fmt::Display for AppcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppcError::TooShort { got, need } => {
                write!(f, "APPC record of {got} bytes is shorter than the {need}-byte header")
            }
            AppcError::UnexpectedVersion { got, expected } => write!(
                f,
                "APPC protocol version 0x{got:02x}, expected 0x{expected:02x}"
            ),
        }
    }
}

impl core::error::Error for AppcError {}

/// A parsed APPC record borrowing the frame it came from.
///
/// Borrowing rather than owning is deliberate: a table read can carry megabytes
/// of application data, and copying it here would put a memcpy of the entire
/// result set on the hot path — one of the costs this library exists to avoid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppcRecord<'a> {
    pub version: u8,
    pub function: AppcFunction,
    /// The complete 80-byte header, including bytes not yet characterised.
    pub header: &'a [u8],
    /// Application data: everything after the header (spec APPC-4).
    pub data: &'a [u8],
}

impl<'a> AppcRecord<'a> {
    /// Parses one record from a complete NI frame payload.
    pub fn parse(frame: &'a [u8]) -> Result<Self, AppcError> {
        if frame.len() < APPC_HEADER_LEN {
            return Err(AppcError::TooShort {
                got: frame.len(),
                need: APPC_HEADER_LEN,
            });
        }
        let version = frame[0];
        if version != APPC_VERSION {
            return Err(AppcError::UnexpectedVersion {
                got: version,
                expected: APPC_VERSION,
            });
        }

        let (header, data) = frame.split_at(APPC_HEADER_LEN);
        Ok(Self {
            version,
            function: AppcFunction::from_code(header[1]),
            header,
            data,
        })
    }

    /// The conversation ID, or `None` when unset.
    ///
    /// Spec APPC-3: the field is eight blanks until the server assigns an ID in
    /// its Initialize response, so all-blank is the sentinel for "not yet
    /// assigned" rather than a legitimate value.
    pub fn conversation_id(&self) -> Option<&'a [u8]> {
        let id = &self.header[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN];
        if id.iter().all(|&b| b == b' ' || b == 0) {
            None
        } else {
            Some(id)
        }
    }

    /// Re-encodes the record exactly as received, unknown header bytes included.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.reserve(self.header.len() + self.data.len());
        out.extend_from_slice(self.header);
        out.extend_from_slice(self.data);
    }
}
