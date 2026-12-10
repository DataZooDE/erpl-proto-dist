//! Error types.

use core::fmt;

pub type Result<T> = core::result::Result<T, Error>;

/// A T100 message's identity, as ABAP itself names it.
///
/// Carried apart from the rendered text because a caller switches on the class
/// and number — matching the text is one translation away from breaking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AbapMessage {
    pub class: String,
    pub ty: String,
    pub number: String,
    pub v1: String,
    pub v2: String,
    pub v3: String,
    pub v4: String,
}

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Ni(erpl_proto_wire::ni::NiError),
    Appc(erpl_proto_wire::appc::AppcError),
    Pro(erpl_proto_wire::cpic::ProError),
    Value(erpl_proto_wire::types::ValueError),
    Serde(crate::ser::SerdeError),
    /// The peer closed the connection before a reply arrived.
    ConnectionClosed { during: &'static str },
    /// The server ended the conversation during logon, before it
    /// authenticated anyone -- a logon with no user or no password (spec
    /// APPC-9). It answers with an EBCDIC `FREE` record rather than RFC_PRO.
    ///
    /// A variant of its own rather than [`Error::ConnectionClosed`], whose
    /// `during` cannot carry what the server said. `number` and `text` are
    /// the record's (`00024`, `error during logon`) and are what `Display`
    /// shows. `message` is the record from its number on, padding included
    /// as U+0080 characters, which is exactly what SAP's libraries report
    /// under `RFC_CLOSED`; the bindings pass that on.
    LogonAborted { number: String, text: String, message: String },
    /// A record arrived that the protocol does not allow at this point.
    UnexpectedRecord {
        during: &'static str,
        got: String,
    },
    /// The server refused the logon.
    ///
    /// `detail` is text the *server* chose to send (e.g. "Name or password is
    /// incorrect"). It is reproduced because it is the only actionable
    /// diagnostic available, but note it is peer-controlled: a hostile server
    /// could reflect arbitrary text, including a credential it was just given.
    /// Callers logging this should treat it as untrusted input.
    LogonFailed { status: u8, detail: String },
    /// A table could not be described by the wire header.
    Table(erpl_proto_wire::arfc::TableError),
    /// The gateway refused a program ID.
    ///
    /// Almost always a missing `reginfo` entry rather than anything wrong with
    /// the client, and the gateway's own text says so.
    RegistrationRefused { program_id: String, message: String },
    /// SNC could not be established, or a protected payload could not be
    /// processed.
    Snc(String),
    /// The ABAP function raised an exception.
    AbapException {
        key: String,
        message: String,
        /// The T100 message behind it, when the server sent one (spec PRO-10a).
        ///
        /// Empty when the server sent none. The kernel does not omit the
        /// fields in that case -- it sends the placeholder `DO`/`410` with
        /// `&STRING&` as its variable -- and that placeholder is filtered out
        /// here, so an empty `class` means "no message" for every caller.
        detail: AbapMessage,
        /// True when the server sent no `AbapExceptionKey` -- so this is a
        /// short dump or a `MESSAGE`, not a declared exception.
        ///
        /// The distinction is not cosmetic and cannot be recovered from the
        /// other fields: a declared exception leaves the conversation usable
        /// and the other two do not (spec PRO-12), while `key` holds the
        /// exception's name and the dump's name alike -- `RAISE_EXCEPTION`
        /// and `COMPUTE_INT_ZERODIVIDE` arrive in different fields and end up
        /// indistinguishable without this.
        dump: bool,
    },
    /// The server compressed a table's rows and we cannot yet decompress them.
    ///
    /// Reported rather than returning an empty table: silently losing every row
    /// of a large result would be a much worse failure than refusing it.
    CompressedTable {
        name: String,
        compressed_bytes: usize,
    },
    /// No pooled connection became available in time.
    PoolTimeout {
        waited: std::time::Duration,
        max_size: usize,
    },
    /// A table's content stream is inconsistent with its declared shape, so it
    /// cannot be split into rows without guessing.
    UndecodableTable {
        name: String,
        stream_bytes: usize,
        row_len: usize,
        declared_rows: usize,
    },
    /// A deep-value section (spec DEEP-1) could not be parsed.
    Deep(erpl_proto_wire::deep::DeepError),
    /// A delta block for a table the call sent (spec TBL-10) did not reconstruct
    /// to the row count the server declared.
    /// An operation that needs a live conversation was asked for after it
    /// ended — a cancel on a closed or already-cancelled connection.
    ///
    /// Reported rather than quietly succeeding: a `cancel` that writes to a
    /// finished conversation stops nothing, and telling the caller it worked
    /// is the failure this whole path exists to avoid.
    ConversationClosed,
    /// The call was cancelled (spec CAN-1).
    ///
    /// Raised in the thread that was waiting for the reply, which is where a
    /// caller can act on it. Unlike a timeout, this one carries a promise: the
    /// server was *told* to stop, and answered to say it had.
    Canceled,
    /// The gateway answered with a diagnostic instead of a protocol message.
    ///
    /// Most often `Conversation <id> not found`: the conversation is gone and
    /// the call never reached ABAP. That last part is what makes it safe to
    /// act on -- the gateway rejected the request, so nothing ran.
    Gateway {
        message: String,
        location: String,
    },
    /// A connection parameter the reference refuses before connecting, with
    /// its wording (`Invalid SYSNR format`). The C ABI reports it as
    /// `RFC_INVALID_PARAMETER`.
    InvalidParameter { message: String },
    /// ABAP called a function back (`DESTINATION 'BACK'`, spec CB-4) that no
    /// handler was installed for. The conversation is over -- SAP's library
    /// deallocates it too -- and the call that was in flight **did** run in
    /// ABAP, so unlike a gateway refusal it must not be re-issued blindly.
    CallbackNotInstalled { function: String },
    TableDelta {
        name: String,
        declared_rows: usize,
        got_rows: usize,
    },
    /// The server answered with an empty data record: an 80-byte APPC header,
    /// no payload, no ABAP status or text.
    ///
    /// This means our *request* was malformed, not that the server rejected it
    /// on the merits -- the single most common, and most misdiagnosed, failure
    /// when developing against the wire protocol. Known causes all shift fields
    /// against the declared message length: a wrong length in the 8-byte
    /// trailer, the EBCDIC header emitted on a continuation record, or an SNC
    /// opening record without its partner announcement or trailer. The fault is
    /// in our encoder or session state, not in reply parsing.
    EmptyReply { during: &'static str },
    /// A capability the blocking client has but this driver does not, reported
    /// loudly instead of writing a record the peer will silently drop.
    Unsupported {
        feature: &'static str,
        detail: String,
    },
    /// A wire desync (spec PRO-2) with a hex window of the bytes around it.
    ///
    /// `Pro` alone carries only an offset; a desync is exactly the case where
    /// the surrounding bytes are the evidence (CLAUDE.md's bisection recipe), so
    /// the transport attaches a [`erpl_proto_wire::cpic::hex_window`] of the reply
    /// buffer when it wraps the codec error.
    WireDesync {
        source: erpl_proto_wire::cpic::ProError,
        window: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Ni(e) => write!(f, "{e}"),
            Error::Appc(e) => write!(f, "{e}"),
            Error::Pro(e) => write!(f, "{e}"),
            Error::Value(e) => write!(f, "{e}"),
            Error::Serde(e) => write!(f, "{e}"),
            Error::ConnectionClosed { during } => {
                write!(f, "connection closed by peer during {during}")
            }
            Error::LogonAborted { number, text, .. } => {
                write!(f, "the server ended the logon: {text} ({number})")
            }
            Error::UnexpectedRecord { during, got } => {
                write!(f, "unexpected record during {during}: {got}")
            }
            Error::LogonFailed { status, detail } => {
                if detail.is_empty() {
                    write!(f, "logon refused by the server (status 0x{status:02x})")
                } else {
                    write!(
                        f,
                        "logon refused by the server (status 0x{status:02x}): {detail}"
                    )
                }
            }
            Error::Table(e) => write!(f, "{e}"),
            Error::RegistrationRefused {
                program_id,
                message,
            } => write!(
                f,
                "the gateway refused program ID {program_id}: {message} \
                 (usually a missing reginfo entry)"
            ),
            Error::Snc(detail) => write!(f, "SNC: {detail}"),
            Error::AbapException { key, message, .. } => {
                write!(f, "ABAP exception {key}: {message}")
            }
            Error::CompressedTable {
                name,
                compressed_bytes,
            } => write!(
                f,
                "table {name} arrived compressed ({compressed_bytes} bytes); \
                 SAP table decompression is not implemented yet"
            ),
            Error::PoolTimeout { waited, max_size } => write!(
                f,
                "no connection became available within {waited:?} (pool limit {max_size})"
            ),
            Error::Deep(e) => write!(f, "deep value section: {e}"),
            Error::ConversationClosed => write!(
                f,
                "the conversation has ended; there is nothing to cancel"
            ),
            Error::Canceled => write!(
                f,
                "the call was cancelled; the conversation is closed"
            ),
            Error::InvalidParameter { message } => f.write_str(message),
            Error::CallbackNotInstalled { function } => write!(
                f,
                "ABAP called {function} back (DESTINATION 'BACK') and no callback handler \
                 is installed for it; the conversation has ended"
            ),
            Error::Gateway { message, location } => {
                if location.is_empty() {
                    write!(f, "gateway: {message}")
                } else {
                    write!(f, "gateway: {message} (from {location})")
                }
            }
            Error::TableDelta {
                name,
                declared_rows,
                got_rows,
            } => write!(
                f,
                "table {name} came back as a delta declaring {declared_rows} rows, \
                 but reconstructed to {got_rows}"
            ),
            Error::UndecodableTable {
                name,
                stream_bytes,
                row_len,
                declared_rows,
            } => write!(
                f,
                "table {name}: {stream_bytes} bytes of content match neither the \
                 declared row width {row_len} nor {declared_rows} rows"
            ),
            Error::EmptyReply { during } => write!(
                f,
                "the server returned an empty reply during {during}: the request \
                 was malformed (a wrong length in the 8-byte trailer, an EBCDIC \
                 header on a continuation record, or a missing SNC partner \
                 announcement/trailer), not rejected on the merits -- the fault \
                 is in our encoder or session state, not in reply parsing"
            ),
            Error::Unsupported { feature, detail } => {
                write!(f, "{feature} is not supported: {detail}")
            }
            Error::WireDesync { source, window } => {
                write!(f, "{source}\n{window}")
            }
        }
    }
}

impl std::error::Error for Error {}

/// Whether `e` has the shape a stale cached [`crate::meta::FunctionMeta`] or
/// [`crate::structure::StructureMeta`] would produce while decoding a reply.
///
/// Used to decide whether a decode failure is worth a self-heal (evict the
/// cached metadata, re-describe, re-decode -- see
/// `docs/plan-metadata-cache.md`) rather than a genuine failure. An **ABAP
/// exception is deliberately excluded**: `decode_call_result` checks for one
/// before it ever types a value (spec PRO-10), so it can only mean the
/// function itself failed on the merits, never that our metadata mis-typed
/// the reply -- evicting on it would cost a wasted describe round trip on
/// every business error a caller's code legitimately raises.
///
/// `TableDelta`/`UndecodableTable` are included alongside the wire-level and
/// value-typing shapes: a table delta that does not reconstruct to its
/// declared row count, or content that does not split into rows at the
/// declared width, is exactly what a stale `FunctionMeta`'s row width would
/// produce for a table parameter -- the same "our interpretation of
/// otherwise well-formed bytes was wrong" shape, one level up from a scalar
/// value.
///
/// Of the two, only `TableDelta` can actually reach
/// `Connection::decode_with_self_heal`: it is raised by `decode_call_result`
/// itself, while `UndecodableTable` is raised later, by `Table::rows()`,
/// once a caller asks for a specific table's rows -- by which point the
/// reply's fields are long gone and self-heal has nothing left to re-decode.
/// `UndecodableTable` is still classified correctly here for a caller of its
/// own that wants to decide, after such a failure, whether a manual
/// `invalidate_function` + re-`describe` + retried call is worth it.
pub fn is_metadata_mismatch(e: &Error) -> bool {
    matches!(
        e,
        Error::WireDesync { .. }
            | Error::Pro(_)
            | Error::Value(_)
            | Error::TableDelta { .. }
            | Error::UndecodableTable { .. }
    )
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
impl From<erpl_proto_wire::ni::NiError> for Error {
    fn from(e: erpl_proto_wire::ni::NiError) -> Self {
        Error::Ni(e)
    }
}
impl From<erpl_proto_wire::appc::AppcError> for Error {
    fn from(e: erpl_proto_wire::appc::AppcError) -> Self {
        Error::Appc(e)
    }
}
impl From<erpl_proto_wire::cpic::ProError> for Error {
    fn from(e: erpl_proto_wire::cpic::ProError) -> Self {
        Error::Pro(e)
    }
}
