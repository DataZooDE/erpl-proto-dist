//! SNC — Secure Network Communications for SAP RFC.
//!
//! See `docs/spec/12-snc.md`.
//!
//! SNC gives an RFC connection encryption, integrity and optionally single
//! sign-on, by running a GSS-API security context over the conversation.
//! Tokens are carried in `SNCFRAME` records inside ordinary APPC data records,
//! and once the context is established every payload is wrapped.
//!
//! The GSS-API implementation is SAP's CommonCryptoLib, loaded at runtime.

pub mod gss;

use core::fmt;
use gss::{GssCredId, GssCtxId, GssError, GssLibrary, GssName};

/// Eyecatcher on every SNC record.
pub const SNCFRAME: &[u8] = b"SNCFRAME";

/// Quality of protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Qop {
    /// Authentication only.
    Authentication,
    /// Authentication and integrity.
    Integrity,
    /// Authentication, integrity and confidentiality.
    Privacy,
}

impl Qop {
    /// GSS request flags for this level.
    pub fn flags(self) -> u32 {
        let base = gss::GSS_C_MUTUAL_FLAG | gss::GSS_C_REPLAY_FLAG | gss::GSS_C_SEQUENCE_FLAG;
        match self {
            Qop::Authentication => base,
            Qop::Integrity => base | gss::GSS_C_INTEG_FLAG,
            Qop::Privacy => base | gss::GSS_C_INTEG_FLAG | gss::GSS_C_CONF_FLAG,
        }
    }
}

/// How to establish SNC on a connection.
#[derive(Debug, Clone)]
pub struct SncConfig {
    /// Path to CommonCryptoLib.
    pub library: String,
    /// Our own SNC name, e.g. `p:CN=CLIENT, O=Example, C=DE`.
    /// Empty selects the GSS mechanism's default initiating identity.
    pub my_name: String,
    /// The server's SNC name.
    pub partner_name: String,
    pub qop: Qop,
}

#[derive(Debug)]
pub enum SncError {
    Gss(GssError),
    /// A record that is not an SNC frame.
    NotAnSncFrame,
    /// A frame whose declared token length exceeds the record.
    TruncatedFrame { declared: usize, available: usize },
    /// Invalid fixed/header-extension boundary; contains no peer payload.
    InvalidHeader { declared: usize },
    /// The token is complete, but its declared following data is not.
    TruncatedData { declared: usize, available: usize },
    /// A payload too large for the frame's length fields to describe.
    FrameTooLarge { what: &'static str, len: usize },
    /// A frame of a kind that makes no sense at this point in the exchange.
    UnexpectedKind { expected: &'static str, got: FrameKind },
}

impl fmt::Display for SncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SncError::Gss(e) => write!(f, "{e}"),
            SncError::NotAnSncFrame => write!(f, "record does not begin with SNCFRAME"),
            SncError::InvalidHeader { declared } => {
                write!(f, "invalid SNC header length or extension boundary ({declared} bytes)")
            }
            SncError::TruncatedData { declared, available } => {
                write!(f, "SNC frame declares {declared} data bytes but only {available} are present")
            }
            SncError::TruncatedFrame {
                declared,
                available,
            } => write!(
                f,
                "SNC frame declares {declared} token bytes but only {available} are present"
            ),
            SncError::FrameTooLarge { what, len } => {
                write!(f, "SNC {what} of {len} bytes does not fit the frame's length field")
            }
            SncError::UnexpectedKind { expected, got } => {
                write!(f, "expected an SNC {expected} frame, got {got:?}")
            }
        }
    }
}

impl std::error::Error for SncError {}

impl From<GssError> for SncError {
    fn from(e: GssError) -> Self {
        SncError::Gss(e)
    }
}

/// An SNC security context in the process of being, or having been,
/// established.
pub struct SncContext {
    library: GssLibrary,
    context: GssCtxId,
    target: GssName,
    /// Our own name, kept so it can be released.
    my_name: GssName,
    credential: GssCredId,
    flags: u32,
    established: bool,
}

impl SncContext {
    /// Loads the GSS library and prepares a context for `config.partner_name`.
    pub fn new(config: &SncConfig) -> Result<Self, SncError> {
        let library = GssLibrary::load(&config.library)?;
        let mut target = library.import_name(&config.partner_name)?;

        // Each acquisition can fail, and `Drop` only runs once the value
        // exists, so anything already imported is released by hand on the way
        // out. Otherwise a bad client name leaks the partner name.
        let own_name = if config.my_name.is_empty() {
            Ok(core::ptr::null_mut())
        } else {
            library.import_name(&config.my_name)
        };
        let mut my_name = match own_name {
            Ok(name) => name,
            Err(e) => {
                library.release_name(&mut target);
                return Err(e.into());
            }
        };
        let credential = match library.acquire_cred(my_name) {
            Ok(credential) => credential,
            Err(e) => {
                library.release_name(&mut target);
                library.release_name(&mut my_name);
                return Err(e.into());
            }
        };

        Ok(Self {
            library,
            context: core::ptr::null_mut(),
            target,
            my_name,
            credential,
            flags: config.qop.flags(),
            established: false,
        })
    }

    /// Produces the next token to send, given the peer's last token.
    ///
    /// Returns `None` once the context is established and no further token is
    /// owed to the peer.
    pub fn step(&mut self, input: Option<&[u8]>) -> Result<Option<Vec<u8>>, SncError> {
        let (token, more) = self.library.init_sec_context(
            &mut self.context,
            self.credential,
            self.target,
            input,
            self.flags,
        )?;
        self.established = !more;
        if token.is_empty() {
            return Ok(None);
        }
        Ok(Some(token))
    }

    /// The partner's name in the form the first SNC record announces it.
    pub fn exported_partner_name(&self) -> Result<Vec<u8>, SncError> {
        Ok(self.library.export_name(self.target)?)
    }

    pub fn is_established(&self) -> bool {
        self.established
    }

    /// Wraps a payload for sending.
    ///
    /// Takes `&mut self` because GSS advances per-message sequence state; two
    /// concurrent wraps on one context would produce tokens the peer rejects.
    pub fn wrap(&mut self, payload: &[u8]) -> Result<Vec<u8>, SncError> {
        Ok(self.library.wrap(self.context, payload, self.flags & gss::GSS_C_CONF_FLAG != 0)?)
    }

    /// Unwraps a received payload.
    pub fn unwrap(&mut self, wrapped: &[u8]) -> Result<Vec<u8>, SncError> {
        Ok(self.library.unwrap(self.context, wrapped, self.flags & gss::GSS_C_CONF_FLAG != 0)?)
    }
}

// SAFETY: the handles are opaque pointers into CommonCryptoLib, owned solely
// by this value and released in `Drop`. Moving them to another thread is
// sound; sharing them is not, which is why `Sync` is deliberately absent --
// the per-message sequence state behind `wrap` would race.
unsafe impl Send for SncContext {}

impl Drop for SncContext {
    fn drop(&mut self) {
        self.library.delete_sec_context(&mut self.context);
        self.library.release_cred(&mut self.credential);
        self.library.release_name(&mut self.target);
        self.library.release_name(&mut self.my_name);
    }
}

/// What an `SNCFRAME` record carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// A context-establishment token from the initiator.
    InitiatorToken,
    /// A context-establishment token from the acceptor.
    AcceptorToken,
    /// Wrapped application data, once the context is established.
    Wrapped,
    Unknown(u8),
}

impl FrameKind {
    pub fn from_code(code: u8) -> Self {
        match code {
            0x02 => FrameKind::InitiatorToken,
            0x04 => FrameKind::AcceptorToken,
            0x09 => FrameKind::Wrapped,
            other => FrameKind::Unknown(other),
        }
    }

    pub fn code(self) -> u8 {
        match self {
            FrameKind::InitiatorToken => 0x02,
            FrameKind::AcceptorToken => 0x04,
            FrameKind::Wrapped => 0x09,
            FrameKind::Unknown(code) => code,
        }
    }
}

/// The adapter identification every token frame carries after the token.
///
/// The reference implementation appends this string verbatim, and its length
/// is what the frame's trailer-length field counts.
pub const ADAPTER_ID: &[u8] = b"Internal SNC-Adapter (Rev 1.1) to CommonCryptoLib";

/// Role word in the sub-header: initiator.
const ROLE_INITIATOR: u16 = 0x007e;
/// Role word in the sub-header: acceptor.
const ROLE_ACCEPTOR: u16 = 0x007a;

/// Fixed prefix, and the sub-header that follows it.
const HEADER: usize = 16;
const SUB_HEADER: usize = 8;
const FIXED_HEADER: usize = HEADER + SUB_HEADER;
/// Extension flags, extension length, mechanism ID preceding the exported name.
const ANNOUNCEMENT_PREFIX: usize = 8;

/// Builds an `SNCFRAME` record.
///
/// Layout, from `captures/nwrfc-snc/`:
///
/// ```text
/// "SNCFRAME"   8 bytes
/// u8  kind         0x02 initiator token, 0x04 acceptor token, 0x09 wrapped
/// u8  version      observed 0x06 throughout
/// u16 BE header    token offset: 24, or 32 + exported partner-name length
/// u32 BE length    token length, excluding the announcement below
/// u32 BE trailer   length of the adapter identification that follows the
///                  token; zero on wrapped-data frames
/// u16 BE           observed 0x0003 throughout
/// u16 BE role      0x007e initiator, 0x007a acceptor, 0x0000 on data
///     announcement (opening record only)
///     token
///     adapter identification
/// ```
///
/// Two things here are easy to get wrong and fail obscurely. The token does
/// not start at byte 16 — reading it there hands GSS the sub-header as the
/// first eight bytes and it answers `GSS_S_DEFECTIVE_TOKEN`. And the opening
/// record must carry `announce`, the partner's exported name: without it the
/// gateway replies with an *empty* data record rather than an error.
///
/// The announcement is `u32 1`, a `u16` length covering the rest, `u16 3`, and
/// then whatever `gss_export_name` returns for the partner.
pub fn encode_frame(
    kind: FrameKind,
    announce: Option<&[u8]>,
    payload: &[u8],
) -> Result<Vec<u8>, SncError> {
    // The length fields are a u32 and a u16. Writing a truncated length beside
    // the full bytes would produce a frame the peer silently misreads, so an
    // oversized payload is refused instead.
    if u32::try_from(payload.len()).is_err() {
        return Err(SncError::FrameTooLarge {
            what: "token",
            len: payload.len(),
        });
    }
    let header_len = if let Some(name) = announce {
        // The complete header must fit, not only the nested extension length.
        if name.len() > usize::from(u16::MAX) - FIXED_HEADER - ANNOUNCEMENT_PREFIX {
            return Err(SncError::FrameTooLarge {
                what: "partner announcement",
                len: name.len(),
            });
        }
        FIXED_HEADER + ANNOUNCEMENT_PREFIX + name.len()
    } else {
        FIXED_HEADER
    };

    let trailer: &[u8] = match kind {
        FrameKind::Wrapped => b"",
        _ => ADAPTER_ID,
    };
    let role = match kind {
        FrameKind::AcceptorToken => ROLE_ACCEPTOR,
        FrameKind::Wrapped => 0,
        _ => ROLE_INITIATOR,
    };

    let capacity = header_len.checked_add(payload.len())
        .and_then(|len| len.checked_add(trailer.len()))
        .ok_or(SncError::FrameTooLarge { what: "record", len: payload.len() })?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(SNCFRAME);
    out.push(kind.code());
    out.push(0x06);
    out.extend_from_slice(&(header_len as u16).to_be_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&(trailer.len() as u32).to_be_bytes());
    out.extend_from_slice(&0x0003u16.to_be_bytes());
    out.extend_from_slice(&role.to_be_bytes());
    if let Some(name) = announce {
        out.extend_from_slice(&1u32.to_be_bytes());
        out.extend_from_slice(&((name.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&0x0003u16.to_be_bytes());
        out.extend_from_slice(name);
    }
    out.extend_from_slice(payload);
    out.extend_from_slice(trailer);
    Ok(out)
}

/// Extracts the kind and token of an `SNCFRAME` record.
pub fn decode_frame_kind(record: &[u8]) -> Result<(FrameKind, &[u8]), SncError> {
    let payload = decode_frame(record)?;
    Ok((FrameKind::from_code(record[8]), payload))
}

/// Extracts the token from an `SNCFRAME` record.
pub fn decode_frame(record: &[u8]) -> Result<&[u8], SncError> {
    if !record.starts_with(SNCFRAME) {
        return Err(SncError::NotAnSncFrame);
    }
    if record.len() < FIXED_HEADER {
        return Err(SncError::InvalidHeader { declared: record.len() });
    }
    let declared = u32::from_be_bytes([record[12], record[13], record[14], record[15]]) as usize;
    let start = usize::from(u16::from_be_bytes([record[10], record[11]]));
    if start < FIXED_HEADER || start > record.len() {
        return Err(SncError::InvalidHeader { declared: start });
    }
    if start > FIXED_HEADER {
        // SDK captures SNC-9: extension flags (4), field length (2), field.
        // Bound the extension by the header, never by the token/data buffer.
        if start < FIXED_HEADER + 6 {
            return Err(SncError::InvalidHeader { declared: start });
        }
        let announced = usize::from(u16::from_be_bytes([record[28], record[29]]));
        if announced > start - (FIXED_HEADER + 6) {
            return Err(SncError::InvalidHeader { declared: start });
        }
    }

    let available = record.len() - start;
    if declared > available {
        return Err(SncError::TruncatedFrame {
            declared,
            available,
        });
    }
    let end = start + declared; // Safe: declared <= record.len() - start.
    let data_len = u32::from_be_bytes([record[16], record[17], record[18], record[19]]) as usize;
    let available_data = record.len() - end;
    if data_len > available_data {
        return Err(SncError::TruncatedData { declared: data_len, available: available_data });
    }
    // APPC may append its own trailer. It is outside the SNC frame.
    Ok(&record[start..end])
}
