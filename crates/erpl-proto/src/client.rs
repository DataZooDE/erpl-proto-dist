//! Blocking RFC client.
//!
//! Sequences the conversation observed in `docs/spec/`:
//!
//! 1. NI routing handshake (codepage negotiation)
//! 2. APPC Initialize -> the server assigns the conversation ID
//! 3. SetPartnerLuName, Allocate
//! 4. an RFC_PRO logon record, checked via ABAP error fields (spec PRO-10 --
//!    LogonStatus is 0x00 even on rejection and must not be trusted)
//! 5. function calls
//! 6. Deallocate

use crate::error::{Error, Result};
use crate::transport::{NiTransport, Transport};

/// A table sent to a function, and the two shapes its rows come in. Defined in
/// the wire crate so a live call and a queued one cannot encode tables
/// differently.
pub use erpl_proto_wire::arfc::{TableInput, TableRows};

/// Deep structures, which travel as XML rather than as a flat image
/// (spec DEEP-1).
pub use erpl_proto_wire::deep::{DeepElement, DeepInput, DeepNode, DeepValue};

use erpl_proto_wire::cpic::{classify_table_stream, Field, ProReader, ProWriter, Tag, TableStream};
use erpl_proto_wire::types::{decode_text_auto, decode_value, utf16le, RfcType, RfcValue};
#[cfg(feature = "test-support")]
use std::net::TcpStream;
use std::time::Duration;
use core::fmt;

/// The kernel release the client announces to the server.
///
/// A fixed value the client presents as its own kernel; it is not the server's
/// (the a4h trial reports 758). The reference client announces 753 and the
/// server accepts it, so it is reproduced verbatim rather than derived -- the
/// number is a compatibility token, not a live version.
const ANNOUNCED_KERNEL: &str = "753";

/// Whether wire tracing is on, from the `SAPRFC_TRACE_WIRE` environment
/// variable, cached after the first look. See the crate-root docs for the full
/// list of `SAPRFC_TRACE_*` toggles.
fn trace_wire() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("SAPRFC_TRACE_WIRE").is_some())
}

/// Dumps one record's payload to stderr when `SAPRFC_TRACE_WIRE` is set.
///
/// The dump renders RFC_PRO fields by name, redacting values whose tag is
/// sensitive (spec: `Tag::is_sensitive`), and falls back to a hex window for a
/// non-RFC_PRO payload (a handshake record, or SNC ciphertext). Costs one
/// cached boolean check when the toggle is off.
pub(crate) fn trace_record(label: &str, data: &[u8]) {
    if trace_wire() {
        eprintln!(
            "[wire] {label} ({} B)\n{}",
            data.len(),
            erpl_proto_wire::cpic::dump_fields(data)
        );
    }
}

/// Wraps a codec error with a hex window of the reply bytes when it points at
/// an offset, so a desync carries the surrounding bytes (the evidence
/// CLAUDE.md's bisection recipe needs) and not just a number. Errors without an
/// offset -- a bad header, our own over-long value -- stay a plain `Pro`.
pub(crate) fn wire_error(buffer: &[u8], e: erpl_proto_wire::cpic::ProError) -> Error {
    match e.offset() {
        Some(off) => Error::WireDesync {
            window: erpl_proto_wire::cpic::hex_window(buffer, off, 48),
            source: e,
        },
        None => Error::Pro(e),
    }
}

#[derive(Clone)]
pub struct ConnectionParams {
    /// Whether to use basXML when the server offers it (spec BXML-10).
    ///
    /// `None`, the default, follows the server: a module the server flags is
    /// called in basXML, exactly as the reference library does. `Some(false)`
    /// forces the classic encoding everywhere, which is the one-line way out
    /// if a value ever renders wrongly, without having to downgrade.
    /// `Some(true)` is not "always basXML" -- the server still has to accept
    /// it -- it is reserved and behaves like `None` today.
    pub basxml: Option<bool>,
    pub host: String,
    /// System number; the gateway port is 33NN (spec: clients dial the gateway,
    /// not the dispatcher).
    pub sysnr: String,
    /// Overrides the port derived from `sysnr`, for proxies and odd landscapes.
    pub port: Option<u16>,
    pub client: String,
    pub user: String,
    pub password: String,
    /// Two-letter language; mapped to SAP's one-character code on the wire.
    pub lang: String,
    pub program: String,
    pub connect_timeout: Duration,
    /// Overrides the Capabilities field (0x0106) sent at logon. Diagnostic
    /// hook: the field's bits are not fully understood, and this makes them
    /// testable against a live system.
    pub capabilities: Option<Vec<u8>>,
    /// Applied to every socket read and write. Without it a peer that accepts
    /// the connection and then stalls would hang the client forever.
    pub io_timeout: Duration,
    /// wsRFC (WebSocket) host; falls back to `host` when unset.
    pub wshost: Option<String>,
    /// wsRFC (WebSocket) TLS port; defaults to 443 when unset.
    pub wsport: Option<u16>,
    /// wsRFC upgrade path (spec WS-2).
    pub ws_path: String,
    /// DER-encoded X.509 client certificate for wsRFC mutual-TLS sign-on
    /// (spec WS-9).
    pub ws_client_cert_der: Option<Vec<u8>>,
    /// PKCS#8 DER private key matching `ws_client_cert_der`.
    pub ws_client_key_pkcs8_der: Option<Vec<u8>>,
    /// SAP SSO2 logon ticket (`MYSAPSSO2`, base64) for wsRFC ticket sign-on
    /// (spec WS-12). Used by [`Connection::open_websocket_ticket`].
    pub ws_mysapsso2: Option<String>,
    /// SNC settings. When present the conversation is protected end to end and
    /// the gateway port becomes `48NN` rather than `33NN`.
    #[cfg(feature = "snc")]
    pub snc: Option<erpl_proto_snc::SncConfig>,
    /// Authenticate using the established SNC identity, never a password.
    #[cfg(feature = "snc")]
    pub snc_sso: bool,
}

/// Redacts the password. Derived `Debug` would leak it into any caller that
/// logs its configuration, which is a very easy mistake to make.
impl fmt::Debug for ConnectionParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionParams")
            .field("host", &self.host)
            .field("sysnr", &self.sysnr)
            .field("port", &self.port)
            .field("client", &self.client)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("lang", &self.lang)
            .field("program", &self.program)
            .field("capabilities", &self.capabilities)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .finish()
    }
}

impl Default for ConnectionParams {
    fn default() -> Self {
        Self {
            // None follows the server, which is what the reference does.
            basxml: None,
            host: "localhost".into(),
            sysnr: "00".into(),
            port: None,
            client: "001".into(),
            user: String::new(),
            password: String::new(),
            lang: "EN".into(),
            program: "erpl_proto".into(),
            connect_timeout: Duration::from_secs(30),
            capabilities: None,
            io_timeout: Duration::from_secs(60),
            wshost: None,
            wsport: None,
            ws_path: "/sap/bc/rfc?sap-apc-stateful=true".into(),
            ws_client_cert_der: None,
            ws_client_key_pkcs8_der: None,
            ws_mysapsso2: None,
            #[cfg(feature = "snc")]
            snc: None,
            #[cfg(feature = "snc")]
            snc_sso: false,
        }
    }
}

/// Gateway port: the explicit override, else 33NN from the system number.
pub(crate) fn gateway_port(params: &ConnectionParams) -> u16 {
    params.port.unwrap_or_else(|| {
        let n: u16 = params.sysnr.parse().unwrap_or(0);
        // An SNC-protected conversation uses the gateway's secure port, 48NN,
        // which the gateway binds as `sapgwNNs` only when SNC is enabled.
        #[cfg(feature = "snc")]
        if params.snc.is_some() {
            return 4800 + n;
        }
        3300 + n
    })
}

impl ConnectionParams {
    /// What identifies the dictionary these parameters reach, for
    /// [`crate::MetaCache::for_system`] (issue #75).
    ///
    /// The server's host and instance, or explicit port; the wsRFC host and
    /// port when there is one. Client, user and language are deliberately not
    /// part of it: the ABAP dictionary is client-independent, so every logon
    /// to the system describes the same interfaces. Lowercased, because host
    /// names are case-insensitive. A route the parameters do not capture -- a
    /// SAProuter string, a message server -- is the caller's to prefix.
    pub fn metadata_key(&self) -> String {
        let endpoint = match self.port {
            Some(port) => format!("port {port}"),
            None => format!("sysnr {}", self.sysnr),
        };
        let mut key = format!("{} {endpoint}", self.host.to_ascii_lowercase());
        if let Some(ws) = &self.wshost {
            key.push_str(&format!(" ws {}:{}", ws.to_ascii_lowercase(), self.wsport.unwrap_or(0)));
        }
        key
    }

    /// SAP uses one-character language codes; the caller's `EN` becomes `E`.
    ///
    /// Public because it is what the connection actually logged on with, which
    /// is what `get_connection_attributes()` has to report: SAP's own client
    /// reports the one-character form there, and a caller comparing the two
    /// libraries sees any difference immediately.
    pub fn sap_language(&self) -> String {
        self.lang.chars().next().unwrap_or('E').to_uppercase().to_string()
    }
}

/// A table returned by a function call.
///
/// Rows are kept as raw bytes: their layout is the DDIC structure the function
/// declares, which only the metadata layer can interpret. Decoding them here
/// would mean guessing.
#[derive(Debug, Clone)]
pub struct Table {
    pub name: String,
    /// Row width the server declared, in bytes: the rows' stride.
    pub row_len: usize,
    /// The rows, as views into one image (spec TBL-12).
    pub rows: crate::Rows,
    /// Number of rows the server declared.
    pub declared_rows: usize,
    /// Reassembled chunked content (spec TBL-3), before classification.
    pub stream: crate::ImageBuf,
    /// Set when the stream turned out to be compressed.
    pub compressed: crate::ImageBuf,
    /// A stream whose length matches neither the declared row width nor the
    /// declared row count, so it cannot be split without guessing.
    pub undecodable: Option<crate::ImageBuf>,
    /// Stream bytes beyond this table's declared share, which belong to a
    /// table the reply did not name.
    pub trailing: crate::ImageBuf,
}

impl Table {
    /// An empty table with the given name and every buffer zeroed.
    ///
    /// The one place the field set is written, so the reply decoder's two
    /// table-opening paths cannot fall out of step when a field is added.
    pub fn empty(name: String) -> Self {
        Table {
            name,
            row_len: 0,
            declared_rows: 0,
            rows: crate::Rows::new(0),
            stream: crate::ImageBuf::new(),
            compressed: crate::ImageBuf::new(),
            undecodable: None,
            trailing: crate::ImageBuf::new(),
        }
    }

    /// Classifies the reassembled chunk stream and, when it is plain, splits it
    /// into rows.
    ///
    /// Spec TBL-3: `0x0305` carries plain content as often as compressed, so
    /// this cannot be decided before the whole stream has arrived.
    fn finish_stream(&mut self) {
        if self.stream.is_empty() {
            return;
        }
        match classify_table_stream(&self.stream) {
            TableStream::Compressed { .. } => {
                let stream = core::mem::take(&mut self.stream);
                // Spec CMP-1: the SAP compression header begins after the
                // 8-byte RFC prefix.
                // The inflated stream becomes the rows' image, so it is
                // inflated straight into the buffer that will hold it.
                match erpl_proto_wire::compress::decompress_into(&stream[8..], crate::ImageBuf::with_capacity) {
                    Ok(plain) => {
                        self.stream = plain;
                        self.split_plain();
                    }
                    Err(_) => self.compressed = stream,
                }
            }
            TableStream::Plain => self.split_plain(),
        }
    }

    /// Makes the content stream the rows' image (spec TBL-12).
    ///
    /// No copy: the inflated (or plain) stream becomes the image the rows
    /// are views into. Cutting it into one `Vec` per row used to cost an
    /// allocation per row while the whole stream was still alive.
    fn split_plain(&mut self) {
        let mut stream = core::mem::take(&mut self.stream);

        // The header declares exactly how many bytes belong to this table: row
        // width times row count. Take precisely that.
        //
        // A chunked reply can carry SEVERAL tables' headers before one
        // concatenated content stream, so the stream is routinely longer than
        // this table's share -- 7 x 1024 of DATA followed by 4 x 206 of an
        // echoed FIELDS, for instance. Splitting the whole stream by our own
        // row width would turn the following table's bytes into extra rows that
        // look real.
        let owned = self.row_len.saturating_mul(self.declared_rows);
        if self.declared_rows == 0 {
            // An empty result set. Every byte in the stream belongs to some
            // other table in the same reply -- typically the echoed FIELDS --
            // so none of it is ours. Falling through to the divides-evenly
            // branch below would report a table that returned nothing as
            // undecodable, which is what an empty WHERE clause used to look
            // like.
            self.trailing = stream;
        } else if self.row_len > 0 && owned > 0 && stream.len() >= owned {
            if stream.len() > owned {
                // Kept for diagnosis rather than discarded: it belongs to a
                // table this reply did not name.
                self.trailing = crate::ImageBuf::from(&stream[owned..]);
                stream.truncate(owned);
            }
            match crate::Rows::from_image(self.row_len, stream) {
                Ok(rows) => self.rows = rows,
                Err(_) => unreachable!("owned is a multiple of row_len"),
            }
        } else {
            // Shorter than the declared rows need -- a truncated delivery,
            // or a header that disagrees with the content. Accepting it as a
            // smaller table when the length happened to divide evenly
            // returned a successful, short result for a corrupt reply.
            self.undecodable = Some(stream);
        }
    }

    /// True when rows arrived compressed and are not yet available.
    pub fn is_compressed(&self) -> bool {
        !self.compressed.is_empty()
    }

    /// The rows, or an error if they could not be decoded.
    pub fn rows(&self) -> crate::Result<&crate::Rows> {
        if self.is_compressed() {
            return Err(crate::Error::CompressedTable {
                name: self.name.clone(),
                compressed_bytes: self.compressed.len(),
            });
        }
        if let Some(stream) = &self.undecodable {
            return Err(crate::Error::UndecodableTable {
                name: self.name.clone(),
                stream_bytes: stream.len(),
                row_len: self.row_len,
                declared_rows: self.declared_rows,
            });
        }
        Ok(&self.rows)
    }
}

/// What a function call returned.
#[derive(Debug, Clone, Default)]
pub struct CallResult {
    /// Scalar exports rendered as text, in the order received.
    pub params: Vec<(String, String)>,
    /// The same exports, typed according to the function's interface.
    pub values: Vec<(String, RfcValue)>,
    pub tables: Vec<Table>,
    /// Deep structures, whose fields arrive as text in the XML section
    /// (spec DEEP-1) rather than in a flat image.
    pub deep: Vec<DeepValue>,
    /// The same section as an element tree. Kept as well as `deep` because a
    /// table type's description (spec DEEP-5) is three levels deep, and
    /// flattening it loses the part that describes the line type.
    pub deep_tree: Vec<DeepElement>,
}

impl CallResult {
    /// The value of a scalar export, trimmed of the blank padding ABAP applies
    /// to fixed-width character fields.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.trim_end())
    }

    /// A typed export value.
    pub fn value(&self, name: &str) -> Option<&RfcValue> {
        self.values.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// An integer export.
    pub fn get_int(&self, name: &str) -> Option<i64> {
        match self.value(name) {
            Some(RfcValue::Int(i)) => Some(*i),
            Some(RfcValue::Text(t)) => t.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn table(&self, name: &str) -> Option<&Table> {
        self.tables.iter().find(|t| t.name == name)
    }
}

/// Information the server reports about itself during logon.
#[derive(Debug, Clone, Default)]
pub struct SystemInfo {
    /// Authenticated SAP user from the logon response (SESSION_USER).
    pub user: String,
    pub system_id: String,
    pub system_name: String,
    pub system_number: String,
    pub host: String,
    pub kernel_release: String,
    pub codepage: String,
}

pub struct Connection {
    /// The transport carrying RFC_PRO records: classic NI/CPI-C or WebSocket.
    /// Everything below (logon, calls, metadata) is transport-agnostic and goes
    /// through `send_record`/`recv_record`.
    transport: Box<dyn Transport>,
    /// Client-generated 16-byte value the server echoes in every record.
    nonce: [u8; 16],
    /// Function interfaces, DDIC structure layouts, element scales, and DDIC
    /// row types (spec META-6: none of these can change within a session).
    /// A handle around a shared cache -- a fresh, unshared one by default
    /// (`MetaCache::new()`), or one explicitly shared across connections (see
    /// `docs/plan-metadata-cache.md`).
    pub(crate) meta: crate::meta_cache::MetaCache,
    /// Structure types currently being described, so a type that reaches
    /// itself through a component does not recurse for ever (spec STR-10).
    /// Transient single-describe state, kept per-connection even when the
    /// cache itself is shared.
    pub(crate) describing: Vec<String>,
    /// Retries a call once, with freshly-fetched metadata, when a self-heal
    /// re-decode still fails after an eviction (request-side staleness --
    /// the stale meta mis-*encoded* the request, not just mis-typed the
    /// reply). Off by default: a retry re-issues the business call, so it is
    /// only safe for read-only/idempotent function modules. See
    /// [`Connection::set_retry_on_stale_metadata`].
    pub(crate) retry_on_stale_metadata: bool,
    /// Outputs the caller does not want from one function: left out of its
    /// `RequestedOutput` on every invoke path until cleared (spec PRO-8a). See
    /// [`Connection::set_not_requested`].
    not_requested: Option<(String, Vec<String>)>,
    /// The caller's basXML veto, copied from [`ConnectionParams::basxml`].
    ///
    /// Kept on the connection because the choice is made per call, after the
    /// interface is known, and the params are not otherwise consulted there.
    pub(crate) saved_basxml: Option<bool>,
    /// Set for the duration of one `invoke`-family call: whether the
    /// self-heal path in `decode_with_self_heal` actually ran, evicted the
    /// cache, and *still* failed the re-decode.
    ///
    /// [`Connection::invoke`]'s opt-in retry must fire on exactly this
    /// condition, not on "the final error merely looks metadata-mismatch
    /// shaped" -- a `WireDesync`/`Pro` error from `collect_fields` has that
    /// same shape but happens *before* any fields exist to self-heal, so
    /// self-heal never runs and never evicts anything for it. Gating the
    /// retry on the raw error shape alone would re-issue the business call
    /// on a genuine wire desync with no confirmed staleness behind it --
    /// exactly the double-execution risk this whole design exists to avoid.
    pub(crate) self_heal_exhausted: bool,
    /// False once the conversation has ended — closed, cancelled, or dropped
    /// by the gateway. Shared with any [`CancelHandle`] taken from it, which
    /// owns a duplicate of the socket and would otherwise write to a
    /// conversation that no longer exists.
    conversation_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// True while a call is in flight: from sending its request until its
    /// final reply record has been read. Shared with any [`CancelHandle`], so
    /// a cancel after the reply arrived is refused rather than sent.
    call_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set once the gateway has said the conversation is gone.
    ///
    /// Nothing can be sent on it again, and a caller that reconnects needs to
    /// know that the call which triggered this never reached ABAP -- so
    /// re-issuing it is safe, where re-issuing after a timeout is not.
    conversation_lost: bool,
    /// Handlers for functions ABAP may call back during a call (spec CB-1),
    /// by function name.
    pub(crate) callbacks: std::collections::HashMap<String, InstalledCallback>,
    /// Counters for the calls made on this connection, when a caller has asked
    /// for them (spec: `crate::throughput`).
    ///
    /// `None` is the whole performance story: every measurement checks this
    /// before reading a clock, so an unmonitored connection takes no
    /// timestamps at all. `Arc` because one set of counters is meant to be
    /// shared across many connections, summing them.
    pub(crate) throughput: Option<std::sync::Arc<crate::throughput::Throughput>>,
    /// Nesting depth of exchanges in flight on this connection.
    ///
    /// A metadata lookup can happen *inside* another call's decode — the
    /// self-heal path re-describes, and a basXML reply resolves row types — so
    /// the inner exchange must not have its network time charged to the outer
    /// one's deserialization as well as to itself. Only the outermost exchange
    /// accumulates a `total`, and only spans at depth 0 are attributed.
    pub(crate) exchange_depth: std::sync::Arc<std::sync::atomic::AtomicU32>,
    pub system: SystemInfo,
}

impl Connection {
    /// Builds a `Connection` around an already-connected transport with a
    /// fresh transient state, sharing the given metadata cache.
    ///
    /// The single place the field set is written, so adding a cache does not
    /// mean editing every opener in lockstep. It does no I/O: `nonce` is the
    /// only per-open value, and the handshake is the transport's to run.
    fn with_transport(transport: Box<dyn Transport>, nonce: [u8; 16], meta: crate::meta_cache::MetaCache) -> Self {
        Self {
            transport,
            nonce,
            meta,
            describing: Vec::new(),
            retry_on_stale_metadata: false,
            not_requested: None,
            // Overwritten by the openers, which know the caller's params.
            saved_basxml: None,
            self_heal_exhausted: false,
            conversation_open: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            call_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            conversation_lost: false,
            callbacks: std::collections::HashMap::new(),
            throughput: None,
            exchange_depth: std::sync::Arc::new(std::sync::atomic::AtomicU32::new(0)),
            system: SystemInfo::default(),
        }
    }

    /// Starts collecting call counters into `throughput`, or stops if `None`.
    ///
    /// One set of counters may be attached to many connections and sums them,
    /// which is the reference's shape and the reason this takes an `Arc`. A
    /// connection carries at most one.
    ///
    /// Nothing is measured while none is attached: every span checks this
    /// field before reading a clock.
    /// The session nonce the server established at logon.
    ///
    /// A background unit's container carries it (spec BGR-7), which is why it
    /// is readable rather than purely internal.
    pub fn nonce(&self) -> &[u8; 16] {
        &self.nonce
    }

    /// How this client describes itself to the backend.
    ///
    /// Only bgRFC needs this assembled: an ordinary call carries the same
    /// facts in its logon record, where the server fills most of them in.
    /// The host name is the machine's own; when it cannot be read, the value
    /// is left empty rather than guessed, since it is reported to ABAP and a
    /// wrong name is worse than an absent one.
    pub fn client_identity(&self) -> erpl_proto_wire::bgrfc::ClientIdentity {
        erpl_proto_wire::bgrfc::ClientIdentity {
            sap_host: self.system.host.clone(),
            client_host: hostname(),
            client_address: "0.0.0.0".to_string(),
            client_address_v6: "::".to_string(),
            program: std::env::current_exe()
                .ok()
                .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
                .unwrap_or_else(|| "erpl-proto".to_string()),
            kernel_release: self.system.kernel_release.clone(),
            kernel_patch: String::new(),
        }
    }

    pub fn set_throughput(&mut self, throughput: Option<std::sync::Arc<crate::throughput::Throughput>>) {
        self.throughput = throughput;
    }

    /// The counters attached to this connection, if any.
    pub fn throughput(&self) -> Option<std::sync::Arc<crate::throughput::Throughput>> {
        self.throughput.clone()
    }

    /// Opens a connection through a SAProuter.
    ///
    /// `route` names the router hops, e.g. `/H/router.example.com/S/3299`. The
    /// final destination is taken from `params`, so the caller does not repeat
    /// it in the route string.
    pub fn open_via_router(params: &ConnectionParams, route: &str) -> Result<Self> {
        Self::open_via_router_with_cache(params, route, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open_via_router`], sharing `meta` with every other
    /// connection holding the same handle instead of starting with an empty,
    /// unshared cache.
    pub fn open_via_router_with_cache(
        params: &ConnectionParams,
        route: &str,
        meta: crate::meta_cache::MetaCache,
    ) -> Result<Self> {
        let transport = NiTransport::connect_via_router(params, route)?;
        let mut conn = Self::with_transport(Box::new(transport), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon(params)?;
        Ok(conn)
    }

    /// Opens a connection and logs on.
    pub fn open(params: &ConnectionParams) -> Result<Self> {
        Self::open_with_cache(params, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open`], sharing `meta` with every other connection
    /// holding the same handle instead of starting with an empty, unshared
    /// cache. This is what [`crate::pool::Pool`] uses to give every
    /// connection it opens the same cache.
    pub fn open_with_cache(params: &ConnectionParams, meta: crate::meta_cache::MetaCache) -> Result<Self> {
        let transport = NiTransport::connect(params)?;
        let mut conn = Self::with_transport(Box::new(transport), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon(params)?;
        Ok(conn)
    }

    /// Opens a wsRFC (WebSocket) connection and signs on with an X.509 client
    /// certificate (spec WS-9).
    ///
    /// The certificate's subject is mapped to a user server-side
    /// (`USREXTID`/`SUSR_CERT_ASSIGN`), so the logon record carries no password.
    /// The wsRFC connection parameters live on `ConnectionParams` (`wshost`,
    /// `wsport`, `ws_path`, `ws_client_cert_der`, `ws_client_key_pkcs8_der`).
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket(params: &ConnectionParams) -> Result<Self> {
        Self::open_websocket_with_cache(params, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open_websocket`], sharing `meta` with every other
    /// connection holding the same handle instead of starting with an empty,
    /// unshared cache.
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_with_cache(params: &ConnectionParams, meta: crate::meta_cache::MetaCache) -> Result<Self> {
        let host = params.wshost.clone().unwrap_or_else(|| params.host.clone());
        let port = params.wsport.unwrap_or(443);
        let cert = params.ws_client_cert_der.clone().ok_or_else(|| Error::UnexpectedRecord {
            during: "wsrfc open",
            got: "missing ws_client_cert_der".into(),
        })?;
        let key = params.ws_client_key_pkcs8_der.clone().ok_or_else(|| Error::UnexpectedRecord {
            during: "wsrfc open",
            got: "missing ws_client_key_pkcs8_der".into(),
        })?;
        let ws = crate::wsrfc::WsTransport::connect_client_cert(
            &host,
            port,
            &params.ws_path,
            &params.client,
            &params.sap_language(),
            cert,
            key,
            params.connect_timeout,
        )?;
        let mut conn = Self::with_transport(Box::new(ws), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon_ws(params)?;
        Ok(conn)
    }

    /// Opens a wsRFC (WebSocket) connection and signs on with **user +
    /// password**, carried in the classic RFC_PRO logon record (field
    /// `0x0117`, scrambled per [`erpl_proto_wire::password`], seeded from the
    /// session nonce).
    ///
    /// This is the SDK client's password path, established by capture: the
    /// WebSocket transport carries the *same* logon record as classic NI RFC —
    /// there is **no** `sap-r3auth` header (that `v=1U` assertion is a
    /// kernel-to-kernel mechanism, not something an SDK-style client mints).
    /// TLS is server-authenticated only; if the ICM endpoint requires SSL
    /// client authentication, supply `ws_client_cert_der` /
    /// `ws_client_key_pkcs8_der` — used **only** for the TLS layer, not as the
    /// logon credential (the password is).
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_password(params: &ConnectionParams) -> Result<Self> {
        Self::open_websocket_password_with_cache(params, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open_websocket_password`], sharing `meta` with every
    /// other connection holding the same handle instead of starting with an
    /// empty, unshared cache.
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_password_with_cache(
        params: &ConnectionParams,
        meta: crate::meta_cache::MetaCache,
    ) -> Result<Self> {
        let host = params.wshost.clone().unwrap_or_else(|| params.host.clone());
        let port = params.wsport.unwrap_or(443);
        let ws = match (&params.ws_client_cert_der, &params.ws_client_key_pkcs8_der) {
            (Some(cert), Some(key)) => crate::wsrfc::WsTransport::connect_client_cert(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                cert.clone(),
                key.clone(),
                params.connect_timeout,
            )?,
            _ => crate::wsrfc::WsTransport::connect(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                params.connect_timeout,
            )?,
        };
        let mut conn = Self::with_transport(Box::new(ws), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon_ws_password(params)?;
        Ok(conn)
    }

    /// Phase-0 probe for the WASM plan (`docs/plan-wsrfc-wasm.md`): password
    /// wsRFC over the **browser-equivalent header-light upgrade** (no `sap-*`
    /// headers). If this signs on, a browser-only wsRFC client is feasible.
    /// Requires a TLS client cert (the a4h wss port demands one at TLS).
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_password_minimal(params: &ConnectionParams) -> Result<Self> {
        Self::open_websocket_password_minimal_with_cache(params, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open_websocket_password_minimal`], sharing `meta`
    /// with every other connection holding the same handle instead of
    /// starting with an empty, unshared cache.
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_password_minimal_with_cache(
        params: &ConnectionParams,
        meta: crate::meta_cache::MetaCache,
    ) -> Result<Self> {
        let host = params.wshost.clone().unwrap_or_else(|| params.host.clone());
        let port = params.wsport.unwrap_or(443);
        // A browser can present neither the sap-* headers nor a client cert. If
        // a cert is supplied we use it for the TLS layer (some ICM configs
        // require it); otherwise this is the fully browser-equivalent path.
        let ws = match (&params.ws_client_cert_der, &params.ws_client_key_pkcs8_der) {
            (Some(cert), Some(key)) => crate::wsrfc::WsTransport::connect_client_cert_minimal(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                cert.clone(),
                key.clone(),
                params.connect_timeout,
            )?,
            _ => crate::wsrfc::WsTransport::connect_minimal(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                params.connect_timeout,
            )?,
        };
        let mut conn = Self::with_transport(Box::new(ws), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon_ws_password(params)?;
        Ok(conn)
    }

    /// Opens a wsRFC connection and signs on with a **SAP SSO2 logon ticket**
    /// (`MYSAPSSO2`, base64), carried in the logon record as field `0x0670`
    /// (spec WS-12) in place of `User`/`Password` — identity is in the ticket.
    /// Requires `params.ws_mysapsso2`. A TLS client cert, if supplied, is used
    /// only for the handshake when the endpoint requires SSL client auth.
    ///
    /// Note: the accepting system must trust the ticket issuer
    /// (`TWPSSO2ACL` / `login/accept_sso2_ticket`); an unconfigured server
    /// rejects the ticket with "Name or password is incorrect".
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_ticket(params: &ConnectionParams) -> Result<Self> {
        Self::open_websocket_ticket_with_cache(params, crate::meta_cache::MetaCache::new())
    }

    /// As [`Connection::open_websocket_ticket`], sharing `meta` with every
    /// other connection holding the same handle instead of starting with an
    /// empty, unshared cache.
    #[cfg(feature = "wsrfc")]
    pub fn open_websocket_ticket_with_cache(
        params: &ConnectionParams,
        meta: crate::meta_cache::MetaCache,
    ) -> Result<Self> {
        if params.ws_mysapsso2.as_deref().unwrap_or("").is_empty() {
            return Err(Error::UnexpectedRecord {
                during: "wsrfc open",
                got: "missing ws_mysapsso2 ticket".into(),
            });
        }
        let host = params.wshost.clone().unwrap_or_else(|| params.host.clone());
        let port = params.wsport.unwrap_or(443);
        let ws = match (&params.ws_client_cert_der, &params.ws_client_key_pkcs8_der) {
            (Some(cert), Some(key)) => crate::wsrfc::WsTransport::connect_client_cert(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                cert.clone(),
                key.clone(),
                params.connect_timeout,
            )?,
            _ => crate::wsrfc::WsTransport::connect(
                &host,
                port,
                &params.ws_path,
                &params.client,
                &params.sap_language(),
                params.connect_timeout,
            )?,
        };
        let mut conn = Self::with_transport(Box::new(ws), derive_nonce(params), meta);
        conn.saved_basxml = params.basxml;
        conn.logon_ws_ticket(params)?;
        Ok(conn)
    }

    /// Bounds this connection's read/write round trips to `timeout`.
    ///
    /// The pool uses this to make its `acquire_timeout` cover the liveness
    /// ping too (L-1): without it a slow ping would block a caller for the
    /// connection's full `io_timeout`, long past the deadline it asked for.
    /// A zero or negative duration is rejected by the OS, so callers pass a
    /// positive remaining budget.
    ///
    /// Public because a per-call deadline is a caller-level concept: a binding
    /// that offers one (the Python `timeout` option) has to narrow the window
    /// for one call and widen it again afterwards.
    pub fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.transport.set_io_timeout(timeout)
    }

    /// Changes only how long a read may wait for the server (`None`: without
    /// limit), leaving writes bounded.
    ///
    /// For a caller that, like SAP's library, lets a call run as long as ABAP
    /// takes, while the logon and every write stay bounded: the C shim opens
    /// with the ordinary timeout -- a listener that accepts and never answers
    /// must still fail the open, as it does in the reference after 60 s
    /// (`oracle/abi_open_timeout`) -- and lifts the read bound only once
    /// the connection is up.
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.transport.set_read_timeout(timeout)
    }

    /// Builds a connection around an already-open stream, with no handshake,
    /// for tests that need a registry entry without a live server. Only
    /// operations that do not touch the wire are valid on the result.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn for_test(stream: TcpStream) -> Self {
        // A test connection never runs a handshake, so its nonce is unused.
        Self::with_transport(
            Box::new(NiTransport::from_stream_for_test(stream)),
            [0; 16],
            crate::meta_cache::MetaCache::new(),
        )
    }

    /// Reads one record, as a call waiting for its reply does, for tests that
    /// need a thread blocked on the wire with no server.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn recv_for_test(&mut self) -> Result<()> {
        self.transport.recv_record("test").map(|_| ())
    }

    /// Marks a call as in flight or not, as the call path does around its
    /// request and final reply, for tests of cancelling with no server.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn set_call_active_for_test(&self, active: bool) {
        self.call_active.store(active, std::sync::atomic::Ordering::SeqCst);
    }

    // -- logon -------------------------------------------------------------

    fn logon(&mut self, params: &ConnectionParams) -> Result<()> {
        let payload = build_logon_message(params, &self.nonce)?;
        self.transport.send_record(&payload)?;

        let (kind, data) = self.transport.recv_record("logon")?;
        if !kind.carries_data() {
            return Err(Error::UnexpectedRecord {
                during: "logon",
                got: "non-data control record".into(),
            });
        }
        check_free_record(&data)?;
        let fields = ProReader::new(&data)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(&data, e))?;
        absorb_system_info(&mut self.system, &fields);
        check_logon(&fields)
    }

    /// Signs a wsRFC session on with an X.509 cert-logon record (spec WS-9).
    ///
    /// Mirrors [`Connection::logon`] but the reply may carry no logon-outcome
    /// field on success (identity comes from the TLS client certificate), so
    /// `check_logon` is only consulted for the error it would report -- its
    /// absence is not a failure.
    #[cfg(feature = "wsrfc")]
    fn logon_ws(&mut self, params: &ConnectionParams) -> Result<()> {
        let record = build_cert_logon(&params.client, &params.sap_language(), "RFCPING");
        self.transport.send_record(&record)?;

        let (_carries_data, data) = self.transport.recv_record("wsrfc logon")?;
        check_free_record(&data)?;
        let fields = ProReader::new(&data)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(&data, e))?;
        absorb_system_info(&mut self.system, &fields);
        // `check_logon` returns Ok when no ABAP error field is present, so this
        // both succeeds on a clean cert sign-on and surfaces a rejection.
        check_logon(&fields)
    }

    /// Signs a wsRFC session on with a **password** logon record: the same
    /// wsRFC framing as [`Connection::logon_ws`] (no EBCDIC `RFC_PRO` header)
    /// but carrying `User` + a scrambled `Password` (`0x0117`) instead of
    /// relying on a TLS client certificate.
    #[cfg(feature = "wsrfc")]
    fn logon_ws_password(&mut self, params: &ConnectionParams) -> Result<()> {
        let record = build_password_logon(params, &self.nonce, "RFCPING")?;
        self.transport.send_record(&record)?;

        let (_carries_data, data) = self.transport.recv_record("wsrfc password logon")?;
        check_free_record(&data)?;
        let fields = ProReader::new(&data)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(&data, e))?;
        absorb_system_info(&mut self.system, &fields);
        check_logon(&fields)
    }

    /// Signs a wsRFC session on with an **SSO2 ticket** logon record (field
    /// `0x0670`) — no `User`/`Password`, wsRFC framing (no EBCDIC header).
    #[cfg(feature = "wsrfc")]
    fn logon_ws_ticket(&mut self, params: &ConnectionParams) -> Result<()> {
        let ticket = params.ws_mysapsso2.as_deref().unwrap_or("");
        let record =
            build_ticket_logon(&params.client, &params.sap_language(), ticket, &self.nonce, "RFCPING");
        self.transport.send_record(&record)?;

        let (_carries_data, data) = self.transport.recv_record("wsrfc ticket logon")?;
        check_free_record(&data)?;
        let fields = ProReader::new(&data)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(&data, e))?;
        absorb_system_info(&mut self.system, &fields);
        check_logon(&fields)
    }
}

/// Builds a wsRFC X.509 cert-logon record (spec WS-9): the session preamble
/// (`Start`/`ProtocolVersion`/`Capabilities`/nonce) plus client/language and an
/// inline function call, carrying **no** password and **no** User field --
/// identity is the TLS client certificate. Field shape mirrors the SDK's
/// cert-logon record.
#[cfg(feature = "wsrfc")]
pub(crate) fn build_cert_logon(client: &str, language: &str, function: &str) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, tag: Tag, val: &[u8]) {
        out.extend_from_slice(&tag.0.to_be_bytes());
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
        out.extend_from_slice(&tag.0.to_be_bytes());
    }
    let mut m = Vec::new();
    field(&mut m, Tag::START, &[3, 1, 1, 1, 1, 1, 0, 0]);
    field(&mut m, Tag::PROTOCOL_VERSION, &[0, 0, 0x0e, 0x0b]);
    field(&mut m, Tag::CAPABILITIES, &[4, 1, 0, 3, 0, 0x0a, 2, 0, 0, 0, 0x23]);
    field(&mut m, Tag(0x0514), &[0u8; 16]); // client session nonce
    field(&mut m, Tag::CLIENT, client.as_bytes()); // ASCII on the logon record
    field(&mut m, Tag(0x0163), &[]);
    field(&mut m, Tag::LANGUAGE, language.as_bytes());
    field(&mut m, Tag(0x0501), &[1]);
    field(&mut m, Tag(0x0502), &[]);
    field(&mut m, Tag::FUNCTION, function.as_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    m
}

/// Builds a wsRFC **password** logon record: the same header-less framing as
/// [`build_cert_logon`] (no EBCDIC `RFC_PRO` header — that is a classic-NI
/// first-record artifact wsRFC omits), plus `User` and a scrambled `Password`
/// field (`0x0117`, seeded from the session nonce per
/// [`erpl_proto_wire::password`]). Mirrors the SDK client's captured password
/// logon record.
#[cfg(feature = "wsrfc")]
pub fn build_password_logon(
    params: &ConnectionParams,
    nonce: &[u8; 16],
    function: &str,
) -> Result<Vec<u8>> {
    fn field(out: &mut Vec<u8>, tag: Tag, val: &[u8]) {
        out.extend_from_slice(&tag.0.to_be_bytes());
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
        out.extend_from_slice(&tag.0.to_be_bytes());
    }
    // The seed travels in the field (first 4 bytes), so obfuscation only — see
    // the warning on `erpl_proto_wire::password`. Derived from the nonce.
    let seed = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    let scrambled = erpl_proto_wire::password::scramble(&params.password, seed).map_err(|e| {
        Error::LogonFailed { status: 0xff, detail: e.to_string() }
    })?;
    let language = params.sap_language();
    let mut m = Vec::new();
    field(&mut m, Tag::START, &[3, 1, 1, 1, 1, 1, 0, 0]);
    field(&mut m, Tag::PROTOCOL_VERSION, &[0, 0, 0x0e, 0x0b]);
    field(&mut m, Tag::CAPABILITIES, &[4, 1, 0, 3, 0, 0x0a, 2, 0, 0, 0, 0x23]);
    field(&mut m, Tag(0x0514), nonce); // client session nonce
    field(&mut m, Tag::CLIENT, params.client.as_bytes());
    field(&mut m, Tag::USER, params.user.as_bytes());
    field(&mut m, Tag::PASSWORD, &scrambled);
    field(&mut m, Tag::LANGUAGE, language.as_bytes());
    field(&mut m, Tag(0x0501), &[1]);
    field(&mut m, Tag(0x0502), &[]);
    field(&mut m, Tag::FUNCTION, function.as_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    Ok(m)
}

/// Builds a wsRFC **SSO2 ticket** logon record: cert-logon framing (no EBCDIC
/// header) with the `MYSAPSSO2` ticket in field `0x0670` and no `User`/`Password`
/// (identity is in the ticket). Mirrors the SDK client's captured ticket record
/// (spec WS-12).
#[cfg(feature = "wsrfc")]
pub(crate) fn build_ticket_logon(
    client: &str,
    language: &str,
    ticket: &str,
    nonce: &[u8; 16],
    function: &str,
) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, tag: Tag, val: &[u8]) {
        out.extend_from_slice(&tag.0.to_be_bytes());
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
        out.extend_from_slice(&tag.0.to_be_bytes());
    }
    let mut m = Vec::new();
    field(&mut m, Tag::START, &[3, 1, 1, 1, 1, 1, 0, 0]);
    field(&mut m, Tag::PROTOCOL_VERSION, &[0, 0, 0x0e, 0x0b]);
    field(&mut m, Tag::CAPABILITIES, &[4, 1, 0, 3, 0, 0x0a, 2, 0, 0, 0, 0x23]);
    field(&mut m, Tag(0x0514), nonce); // client session nonce
    field(&mut m, Tag::CLIENT, client.as_bytes());
    field(&mut m, Tag::SSO2_TICKET, ticket.as_bytes());
    field(&mut m, Tag::LANGUAGE, language.as_bytes());
    field(&mut m, Tag(0x0501), &[1]);
    field(&mut m, Tag(0x0502), &[]);
    field(&mut m, Tag::FUNCTION, function.as_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    m.extend_from_slice(&0u16.to_be_bytes());
    m.extend_from_slice(&0xffffu16.to_be_bytes());
    m
}

/// A call ABAP makes back into this client while one of the client's calls is
/// in flight -- `CALL FUNCTION ... DESTINATION 'BACK'` (spec 21-callback).
#[derive(Debug, Clone)]
pub struct CallbackRequest {
    /// The function ABAP is calling back.
    pub function: String,
    /// The ABAP program that placed the callback.
    pub program: String,
    /// Import parameters, typed by the description the handler was installed
    /// with.
    pub imports: Vec<(String, RfcValue)>,
    /// The exports ABAP asked for; a handler's other exports are not sent.
    pub requested_outputs: Vec<String>,
    /// The TABLES parameters ABAP passed, whole (spec CB-7). Each goes back
    /// in the answer, as the handler returns it or else unchanged.
    pub tables: Vec<Table>,
}

/// What a handler answers a callback with: its exports, and the tables it
/// changed (spec CB-7). A table ABAP passed that is not in `tables` goes back
/// as it came, which is what SAP's library does with a table its handler
/// never touched; a table ABAP did not pass is not sent.
#[derive(Debug, Clone, Default)]
pub struct CallbackAnswer {
    pub exports: Vec<(String, RfcValue)>,
    pub tables: Vec<TableInput>,
}

impl From<Vec<(String, RfcValue)>> for CallbackAnswer {
    fn from(exports: Vec<(String, RfcValue)>) -> Self {
        CallbackAnswer { exports, tables: Vec::new() }
    }
}

/// Answers a callback: the exports and tables, or the failure to raise in ABAP.
pub type CallbackHandler = Box<
    dyn FnMut(&CallbackRequest) -> std::result::Result<CallbackAnswer, crate::server::ServerFailure> + Send,
>;

/// A handler and what it needs to answer without a round trip. Everything is
/// resolved at installation because a callback cannot describe anything: the
/// conversation is mid-call, and a metadata lookup on it would be answered as
/// the callback's reply.
pub(crate) struct InstalledCallback {
    meta: std::sync::Arc<crate::meta::FunctionMeta>,
    handler: CallbackHandler,
    /// The scale of each packed-decimal parameter, by data element. Encoding a
    /// BCD needs it, and looking it up mid-call is impossible.
    scales: std::collections::HashMap<String, u32>,
}

impl InstalledCallback {
    /// A handler for `meta`, with the scale of each packed-decimal parameter
    /// resolved through `scale` now, while a lookup is still possible.
    pub(crate) fn new(
        meta: crate::meta::FunctionMeta,
        handler: CallbackHandler,
        mut scale: impl FnMut(&str) -> Result<u32>,
    ) -> Result<Self> {
        let mut scales = std::collections::HashMap::new();
        for p in &meta.parameters {
            if p.ty == RfcType::Bcd && !p.ref_type.is_empty() {
                let key = p.ref_type.to_ascii_uppercase();
                if !scales.contains_key(&key) {
                    let decimals = scale(&key)?;
                    scales.insert(key, decimals);
                }
            }
        }
        Ok(InstalledCallback { meta: std::sync::Arc::new(meta), handler, scales })
    }

    /// The function this handler answers.
    pub(crate) fn function_name(&self) -> &str {
        &self.meta.name
    }

    /// The answer to one callback record -- sans-IO, so the synchronous and
    /// asynchronous drivers run the same code. The caller finds the function
    /// with [`callback_function`] and the handler by its name first.
    pub(crate) fn answer(&mut self, function: &str, data: &[u8]) -> Result<Vec<u8>> {
        let fields = ProReader::new(data)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(data, e))?;
        let text_of = |tag: Tag| fields.iter().find(|f| f.tag == tag).map(|f| decode_text(f.value).trim().to_string());
        let requested_outputs: Vec<String> = fields
            .iter()
            .filter(|f| f.tag == Tag::REQUESTED_OUTPUT)
            .map(|f| decode_text(f.value).trim().to_string())
            .collect();
        // A callback carries ParameterName/ParameterValue pairs and whole
        // tables as a reply does, so the reply decoder types them -- by the
        // installed description.
        let decoded = decode_call_result(&fields, Some(&self.meta), &[])?;
        let request = CallbackRequest {
            function: function.to_string(),
            program: text_of(Tag::PROGRAM).unwrap_or_default(),
            imports: decoded.values,
            requested_outputs: requested_outputs.clone(),
            tables: decoded.tables,
        };

        let mut writer = ProWriter::continuation();
        match (self.handler)(&request) {
            Ok(answer) => {
                // CB-2: only what ABAP asked for, in the reply's own form.
                for (name, value) in &answer.exports {
                    let wanted = requested_outputs.is_empty()
                        || requested_outputs.iter().any(|w| w.eq_ignore_ascii_case(name));
                    if !wanted {
                        continue;
                    }
                    let bytes = self.encode_export(name, value)?;
                    writer
                        .push(Tag::PARAMETER_NAME, &utf16le(name))
                        .push(Tag::PARAMETER_VALUE, &bytes);
                }
                // CB-7: every table ABAP passed goes back whole, after the
                // exports -- the handler's version if it gave one, else the
                // rows as they came -- at the width ABAP declared.
                let mut tables = Vec::with_capacity(request.tables.len());
                for sent in &request.tables {
                    let rows = match answer.tables.iter().find(|t| t.name.eq_ignore_ascii_case(&sent.name)) {
                        Some(table) => table.rows.clone(),
                        None => TableRows::Raw(sent.rows()?.iter().map(|r| r.to_vec()).collect()),
                    };
                    tables.push(TableInput { name: sent.name.clone(), rows, row_bytes: sent.row_len });
                }
                erpl_proto_wire::arfc::write_answer_tables(&mut writer, &tables).map_err(Error::Table)?;
            }
            // CB-3: the exception key, then the 0x0667 field that closes a
            // raise. SAP's library put 8 non-zero bytes there; the registered
            // server's zeros are accepted (open question in the spec).
            Err(crate::server::ServerFailure::Exception(name)) => {
                writer.push(Tag::ABAP_EXCEPTION_KEY, &utf16le(&name));
                writer.push(Tag(0x0667), &[0; 8]);
            }
            Err(crate::server::ServerFailure::Message { class, number, kind, variables }) => {
                use erpl_proto_wire::server_templates::{TAG_MESSAGE_CLASS, TAG_MESSAGE_NUMBER, TAG_MESSAGE_TYPE};
                writer
                    .push(Tag(TAG_MESSAGE_CLASS), &utf16le(&class))
                    .push(Tag(TAG_MESSAGE_TYPE), &utf16le(&kind))
                    .push(Tag(TAG_MESSAGE_NUMBER), &utf16le(&number));
                for (index, value) in variables.iter().take(4).enumerate() {
                    writer.push(Tag(0x0411 + index as u16), &utf16le(value));
                }
                writer.push(Tag::ABAP_ERROR_MESSAGE, &[]);
                writer.push(Tag(0x0667), &[0; 8]);
            }
        }
        let mut payload = writer.finish().map_err(Error::Pro)?;
        erpl_proto_wire::cpic::append_trailer(&mut payload);
        Ok(payload)
    }

    /// One export at the width its declaration gives, as a call's import is
    /// encoded -- with the scale resolved at installation for a BCD.
    fn encode_export(&self, name: &str, value: &RfcValue) -> Result<Vec<u8>> {
        let (ty, length, decimals) = match self.meta.parameter(name) {
            Some(p) => (p.ty, p.length_bytes, self.scales.get(&p.ref_type.to_ascii_uppercase()).copied().unwrap_or(0)),
            None => (RfcType::String, 0, 0),
        };
        erpl_proto_wire::types::encode_value_scaled(value, ty, length, decimals).map_err(Error::Value)
    }
}

/// The function a record calls, if it is a callback rather than a reply
/// (spec CB-1): a reply never carries a `Function` field.
pub(crate) fn callback_function(data: &[u8]) -> Result<Option<String>> {
    let fields = ProReader::new(data)
        .and_then(|r| r.collect_fields())
        .map_err(|e| wire_error(data, e))?;
    Ok(fields
        .iter()
        .find(|f| f.tag == Tag::FUNCTION)
        .map(|f| decode_text(f.value).trim().to_string()))
}

/// Builds the RFC_PRO logon message.
///
/// Extracted so the async driver runs exactly this code rather than a parallel
/// copy: a protocol fix then lands in both frontends at once, which is the
/// point of keeping the protocol sans-IO.
pub(crate) fn build_logon_message(
    params: &ConnectionParams,
    nonce: &[u8; 16],
) -> Result<Vec<u8>> {
    #[cfg(feature = "snc")]
    let sso = params.snc_sso;
    #[cfg(not(feature = "snc"))]
    let sso = false;
    #[cfg(feature = "snc")]
    if sso && params.snc.is_none() {
        return Err(Error::LogonFailed { status: 0xff,
            detail: "SNC SSO requires an SNC-protected connection".into() });
    }
    // Captured from SAP SDK snc_sso=1: no PASSWORD field at all. Do not
    // scramble even a supplied password in SSO mode (nor fall back to it).
    let scrambled_password = if sso { None } else {
        let seed = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
        Some(erpl_proto_wire::password::scramble(&params.password, seed)
            .map_err(|e| Error::LogonFailed { status: 0xff, detail: e.to_string() })?)
    };

    let partner_host = hostname();
    let (client_address, client_address_v6) = local_addresses();

    let mut writer = ProWriter::new();
    writer
        .push(Tag::START, &[0x03, 0x01, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00])
        .push(Tag::PROTOCOL_VERSION, &[0x00, 0x00, 0x0e, 0x0b])
        .push(
            Tag::CAPABILITIES,
            params.capabilities.as_deref().unwrap_or(&[
                0x04, 0x01, 0x00, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x00, 0x23,
            ]),
        )
        .push(Tag::SESSION_NONCE, nonce)
        .push(Tag::CLIENT, params.client.as_bytes())
        .push(Tag::USER, params.user.as_bytes());
    if let Some(password) = scrambled_password {
        writer.push(Tag::PASSWORD, &password);
    }
    writer.push(Tag::LANGUAGE, params.sap_language().as_bytes())
        .push(Tag(0x0501), &[0x01])
        // The client's own identity, in the reference's order and with its
        // values. `Destination` is the literal `<unknown>`, not a host: the
        // reference reports the *named destination* it was opened from, and a
        // connection built from explicit parameters has no name. Sending a
        // host there is what an earlier attempt got wrong.
        //
        // Ordinary calls work without any of this -- which is why it was never
        // sent -- but the server's logon reply then carries an empty
        // `Destination` where the reference's carries the system's host, so
        // the server does record it (spec BGR-5).
        .push(Tag::CLIENT_ADDRESS, client_address.as_bytes())
        .push(Tag::PARTNER_SYSTEM, client_address_v6.as_bytes())
        .push(Tag::CONNECTION_TYPE, b"E")
        .push(Tag::KERNEL_RELEASE, ANNOUNCED_KERNEL.as_bytes())
        .push(Tag::KERNEL_PATCH, ANNOUNCED_KERNEL.as_bytes())
        .push(Tag::PARTNER_HOST, partner_host.as_bytes())
        .push(Tag::DESTINATION, b"<unknown>")
        .push(Tag::PROGRAM, params.program.as_bytes())
        .push(Tag(0x0502), &[])
        .push(Tag::KERNEL, ANNOUNCED_KERNEL.as_bytes())
        .push(Tag::FUNCTION, b"RFCPING");
    let mut payload = writer.finish().map_err(Error::Pro)?;
    erpl_proto_wire::cpic::append_trailer(&mut payload);
    Ok(payload)
}

/// Spec APPC-9: a logon with no user or no password is not answered in
/// RFC_PRO. The server ends the conversation with an EBCDIC `FREE` record,
/// which the RFC_PRO reader takes for a field truncated at offset 0 -- what
/// this reported until erpl-proto#85. Checked on every logon reply. It has
/// been measured on the classic one only; the wsRFC ones are checked too,
/// since the shape is specific enough that the check cannot misfire.
pub(crate) fn check_free_record(data: &[u8]) -> Result<()> {
    match erpl_proto_wire::cpic::parse_free_record(data) {
        Some(record) => Err(Error::LogonAborted {
            number: record.number,
            text: record.text,
            message: record.message,
        }),
        None => Ok(()),
    }
}

/// Decides whether a logon reply reports failure.
pub(crate) fn check_logon(fields: &[Field<'_>]) -> Result<()> {
    // Spec PRO-10: `LogonStatus` is 0x00 even for a rejected logon — the
    // reference implementation receives exactly the same value with a wrong
    // password. Failure is signalled by an ABAP error field instead, so
    // that is what decides success here.
    if let Some(field) = fields
        .iter()
        .find(|f| f.tag == Tag::ABAP_ERROR_MESSAGE || f.tag == Tag::ABAP_EXCEPTION_KEY)
    {
        let status = fields
            .iter()
            .find(|f| f.tag == Tag::LOGON_STATUS)
            .and_then(|f| f.value.first().copied())
            .unwrap_or(0xff);
        return Err(Error::LogonFailed {
            status,
            detail: decode_text(field.value),
        });
    }
    Ok(())

}

/// Records what the server reported about itself during logon.
pub(crate) fn absorb_system_info(system: &mut SystemInfo, fields: &[Field<'_>]) {
    for field in fields {
        let text = decode_text(field.value);
        match field.tag {
            Tag::SESSION_USER => system.user = text.trim_end().to_string(),
            Tag::SYSTEM_ID => system.system_id = text,
            Tag::SYSTEM_NAME => system.system_name = text,
            Tag::SYSTEM_NUMBER => system.system_number = text,
            Tag::SYSTEM_HOST => system.host = text,
            Tag::KERNEL_RELEASE => system.kernel_release = text,
            Tag::SYSTEM_CODEPAGE => system.codepage = text,
            _ => {}
        }
    }
}

impl Connection {
    // -- calls -------------------------------------------------------------

    /// Invokes an ABAP function module.
    ///
    /// `imports` are the input parameters; `exports` names the parameters to
    /// return. Spec PRO-8: the server returns only what `RequestedOutput` asks
    /// for, so an empty `exports` yields an empty result rather than everything.
    ///
    /// Values are exchanged as text. Typed and zero-copy paths come with the
    /// value layer; this is the dynamic surface that erpl needs anyway, since
    /// it discovers signatures at query time.
    pub fn call(
        &mut self,
        function: &str,
        imports: &[(&str, &str)],
        exports: &[&str],
    ) -> Result<CallResult> {
        let encoded: Vec<(String, Vec<u8>)> = imports
            .iter()
            .map(|(n, v)| (n.to_string(), utf16le(v)))
            .collect();
        let exports: Vec<String> = exports.iter().map(|s| s.to_string()).collect();
        self.call_encoded(function, &encoded, &exports, None)
    }

    /// Sends a call whose parameter values are already encoded.
    ///
    /// `meta`, when present, types the *response* so integers come back as
    /// integers rather than as mojibake text.
    fn call_encoded(
        &mut self,
        function: &str,
        imports: &[(String, Vec<u8>)],
        exports: &[String],
        meta: Option<&crate::meta::FunctionMeta>,
    ) -> Result<CallResult> {
        // Only the message build is timed as serialization. `encode_parameters`
        // is deliberately outside it: encoding a parameter can need a DDIC
        // lookup, which is an RFC call on this same connection, and charging
        // its network time to this call's CPU time would count it twice.
        let payload = crate::throughput::timed!(
            self.throughput,
            add_serialization,
            build_call_message(function, imports, exports)
        )?;
        self.exchange_call(payload, meta)
    }

    /// Reads a complete RFC_PRO reply, reassembling APPC fragments.
    ///
    /// Spec APPC-6: application data above roughly 28 KB is split across
    /// several Data records, so one record is not one message. Fragments are
    /// appended until the field sequence parses to its end marker.
    fn recv_pro_message(&mut self) -> Result<crate::ImageBuf> {
        use erpl_proto_wire::cpic::Reassembly;
        // Into an ImageBuf, not a Vec: a large reply would otherwise be a
        // glibc-mapped block whose free raises the allocator's threshold, the
        // fault the reply image itself avoids (BENCHMARKS.md).
        let mut reasm = erpl_proto_wire::cpic::ProReassembler::with_buffer(crate::ImageBuf::new());
        loop {
            let (kind, data) = self.transport.recv_record("function call")?;
            // Spec CAN-1: the cancel acknowledgement arrives here, in the
            // thread that was waiting for the reply. Keyed on the record being
            // that acknowledgement (`0xd6`) rather than on "we sent a cancel
            // and something non-data came back" — under the looser test a
            // `Deallocate`, or any control record at all, was reported as a
            // cancel that had worked.
            if kind == crate::transport::RecordKind::Canceled {
                self.mark_conversation_over();
                return Err(Error::Canceled);
            }
            if !kind.carries_data() {
                return Err(Error::UnexpectedRecord {
                    during: "function call",
                    got: "non-data control record".into(),
                });
            }
            // A gateway diagnostic is not RFC_PRO and never will be: fed to
            // the reader it looks like a field that is not finished yet, so
            // the loop would wait for a continuation that never comes and the
            // call would die of the I/O timeout with nothing said about why.
            if let Some(err) = erpl_proto_wire::cpic::parse_gateway_error(&data) {
                self.mark_conversation_over();
                return Err(Error::Gateway {
                    message: err.message,
                    location: err.location,
                });
            }
            match reasm.push(&data) {
                Ok(Reassembly::Complete) => return Ok(reasm.into_message()),
                Ok(Reassembly::NeedMore) => {}
                // An empty data record means our request was malformed, not
                // that the server rejected it -- diagnosed as such rather than
                // as a bad EBCDIC header from parsing the empty buffer.
                Ok(Reassembly::Empty) => {
                    return Err(Error::EmptyReply {
                        during: "function call",
                    })
                }
                Err(e) => return Err(wire_error(reasm.buffer(), e)),
            }
        }
    }
}

/// Builds an RFC_PRO call message (spec PRO-8). Shared with the async driver.
pub fn build_call_message(
    function: &str,
    imports: &[(String, Vec<u8>)],
    exports: &[String],
) -> Result<Vec<u8>> {
    build_call_message_with_tables(function, imports, exports, &[])
}

/// As [`build_call_message`], with input tables (spec TBL-7).
pub(crate) fn build_call_message_with_tables(
    function: &str,
    imports: &[(String, Vec<u8>)],
    exports: &[String],
    tables: &[TableInput],
) -> Result<Vec<u8>> {
    build_call_message_full(function, imports, exports, tables, &[])
}

/// As [`build_call_message_with_tables`], with deep structures (spec DEEP-1).
pub(crate) fn build_call_message_full(
    function: &str,
    imports: &[(String, Vec<u8>)],
    exports: &[String],
    tables: &[TableInput],
    deep: &[DeepInput],
) -> Result<Vec<u8>> {
    // Field order matters. The server answers with an empty record if the
    // call is not framed the way the reference implementation frames it:
    // an empty 0x0502, the kernel release, the function name, then an
    // empty 0x0512 before any parameter.
    // Spec PRO-1a: only the logon record carries the EBCDIC header.
    let mut writer = ProWriter::continuation();
    writer
        .push(Tag(0x0502), &[])
        .push(Tag::KERNEL, &utf16le(ANNOUNCED_KERNEL))
        .push(Tag::FUNCTION, &utf16le(function))
        .push(Tag(0x0512), &[]);
    for name in exports {
        writer.push(Tag::REQUESTED_OUTPUT, &utf16le(name));
    }
    for (name, value) in imports {
        writer
            .push(Tag::PARAMETER_NAME, &utf16le(name))
            .push(Tag::PARAMETER_VALUE, value);
    }

    // Spec DEEP-1: one bracketed section carries every deep parameter of the
    // call, after the ordinary values and before the tables.
    if !deep.is_empty() {
        let xml = erpl_proto_wire::deep::encode(deep);
        writer
            .push(Tag::DEEP_SECTION, &[])
            .push(Tag::DEEP_CONTENT, xml.as_bytes())
            .push(Tag::DEEP_SECTION, &[]);
    }

    erpl_proto_wire::arfc::write_tables(&mut writer, tables).map_err(Error::Table)?;

    let mut payload = writer.finish().map_err(Error::Pro)?;
    erpl_proto_wire::cpic::append_trailer(&mut payload);
    Ok(payload)
}

/// Restores an exchange-nesting depth however the exchange ends.
///
/// A call that fails must leave the depth as it found it, or every later call
/// on the connection looks nested and stops recording a total.
struct DepthGuard(std::sync::Arc<std::sync::atomic::AtomicU32>);

impl DepthGuard {
    fn enter(depth: std::sync::Arc<std::sync::atomic::AtomicU32>) -> Self {
        depth.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self(depth)
    }
}

impl Drop for DepthGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// The inflated basXML document a reply carries, if it carries one.
///
/// `0x4002` is one field in every capture, but the payload is concatenated
/// rather than assumed single so a split section cannot silently truncate.
fn basxml_payload(fields: &[Field<'_>]) -> Result<Option<Vec<u8>>> {
    let mut deflated = Vec::new();
    let mut seen = false;
    for field in fields {
        if field.tag == Tag::BASXML_PAYLOAD {
            seen = true;
            deflated.extend_from_slice(field.value);
        }
    }
    if !seen {
        return Ok(None);
    }
    // The cap bounds a decompression bomb: a reply is untrusted input, and an
    // inflate with no ceiling is a denial of service waiting to happen.
    const MAX_DOCUMENT: usize = 64 * 1024 * 1024;
    let inflated = erpl_proto_wire::compress::inflate_raw(&deflated, MAX_DOCUMENT).map_err(|e| {
        Error::Unsupported { feature: "basxml", detail: format!("inflating the reply: {e:?}") }
    })?;
    Ok(Some(inflated))
}

/// `ERPL_DUMP_BASXML=1` prints a basXML document, the way `ERPL_DUMP_FIELDS`
/// prints a reply's fields; `ERPL_DUMP_BASXML_DIR=<dir>` also writes it as
/// `<function>.<request|reply>.bxml`, the inflated token stream the offline
/// fixtures hold.
///
/// A basXML request that ABAP dislikes comes back as a short dump naming
/// nothing, so the only way to see what was actually sent is to print it; a
/// reply the decoder refuses is likewise only diagnosable from the document.
fn dump_basxml(kind: &str, function: &str, inflated: &[u8]) {
    if std::env::var_os("ERPL_DUMP_BASXML").is_some() {
        eprintln!("--- basXML {kind} for {function} ---");
        eprintln!("{}", String::from_utf8_lossy(inflated));
        eprintln!("--- end ---");
    }
    if let Some(dir) = std::env::var_os("ERPL_DUMP_BASXML_DIR") {
        let path = std::path::Path::new(&dir)
            .join(format!("{}.{kind}.bxml", function.trim().to_ascii_lowercase()));
        if let Err(e) = std::fs::write(&path, inflated) {
            eprintln!("ERPL_DUMP_BASXML_DIR: cannot write {}: {e}", path.display());
        }
    }
}

/// Builds a basXML call: the same envelope, with a document in place of the
/// classic body (spec BXML-1).
///
/// A basXML call carries **no** parameter pairs, no table fields and no deep
/// section — every parameter is inside the document — so this is a replacement
/// for `build_call_message_full`, not an addition to it. Sending both would
/// give ABAP every value twice, in two encodings.
pub(crate) fn build_call_message_basxml(
    function: &str,
    exports: &[String],
    document: &erpl_proto_wire::basxml::Document,
) -> Result<Vec<u8>> {
    let mut writer = ProWriter::continuation();
    writer
        .push(Tag(0x0502), &[])
        .push(Tag::KERNEL, &utf16le(ANNOUNCED_KERNEL))
        .push(Tag::FUNCTION, &utf16le(function))
        .push(Tag(0x0512), &[]);
    for name in exports {
        writer.push(Tag::REQUESTED_OUTPUT, &utf16le(name));
    }

    // Spec BXML-9: the block type is free choice, and the server accepts our
    // fixed-Huffman output as readily as the reference's dynamic tables.
    let inflated = erpl_proto_wire::basxml::render(document);
    dump_basxml("request", function, &inflated);
    let deflated = erpl_proto_wire::compress::deflate_raw(&inflated);
    writer
        .push(Tag::BASXML_VERSION, &erpl_proto_wire::basxml::FIELD_VERSION)
        .push(Tag::BASXML_PAYLOAD, &deflated)
        .push(Tag::BASXML_END, &[]);

    let mut payload = writer.finish().map_err(Error::Pro)?;
    erpl_proto_wire::cpic::append_trailer(&mut payload);
    Ok(payload)
}

/// Test support, not API.
#[doc(hidden)]
pub mod test_support {
    use super::*;

    /// Receives the RFC_PRO `message` through the path a call takes --
    /// APPC-sized records, reassembly, field parse and decode, with no
    /// metadata. Lets a test in a binary of its own drive the whole receive
    /// path; `tests/mmap_threshold_*_reply.rs` check that nothing on it frees
    /// a large glibc block.
    ///
    /// Each record is cut from `message` when it is received and freed once
    /// appended, as the real transport's are: records cut in advance would be
    /// freed together and leave a heap region the size of the reply, which a
    /// test probing the allocator would misread.
    pub fn receive_reply(message: std::sync::Arc<Vec<u8>>) -> Result<CallResult> {
        struct Replay {
            message: std::sync::Arc<Vec<u8>>,
            at: usize,
        }
        impl crate::transport::Transport for Replay {
            fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
                *sent += data.len();
                Ok(())
            }
            fn recv_record(&mut self, during: &'static str) -> Result<(crate::transport::RecordKind, Vec<u8>)> {
                if self.at >= self.message.len() {
                    return Err(Error::UnexpectedRecord {
                        during,
                        got: "the end of the scripted reply".into(),
                    });
                }
                let end = (self.at + erpl_proto_wire::appc::MAX_FRAGMENT_BYTES).min(self.message.len());
                let record = self.message[self.at..end].to_vec();
                self.at = end;
                Ok((crate::transport::RecordKind::Data, record))
            }
            fn set_io_timeout(&self, _timeout: std::time::Duration) -> std::io::Result<()> {
                Ok(())
            }
            fn conversation_id_display(&self) -> String {
                String::new()
            }
        }
        let mut conn = Connection::with_transport(
            Box::new(Replay { message, at: 0 }),
            [0; 16],
            crate::meta_cache::MetaCache::new(),
        );
        let message = conn.recv_reply_serving_callbacks()?;
        let fields = ProReader::new(&message)
            .and_then(|r| r.collect_fields())
            .map_err(|e| wire_error(&message, e))?;
        decode_call_result(&fields, None, &[])
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static DUMP_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Prints a reply's whole field sequence when `ERPL_DUMP_FIELDS` is set.
///
/// Every table-delta rule in this file was read off this dump; without it the
/// only evidence a shape is wrong is a table that is quietly the wrong length.
///
/// Called *outside* the deserialization span rather than from inside
/// `decode_call_result`, because writing to stderr for every field of a reply
/// is I/O, and I/O inside a timing span makes the measurement a measurement of
/// the terminal. Read once, so the hot path pays an atomic load and not a
/// `getenv`.
pub(crate) fn dump_fields(fields: &[Field<'_>]) {
    // Counted so a test can assert the dump happens exactly once per reply.
    // Moving it out of `decode_call_result` silently stopped the async driver
    // dumping at all, which nothing caught; this makes the next such move
    // fail loudly.
    #[cfg(test)]
    DUMP_CALLS.with(|c| c.set(c.get() + 1));

    static DUMP: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if !*DUMP.get_or_init(|| std::env::var_os("ERPL_DUMP_FIELDS").is_some()) {
        return;
    }
    for f in fields {
        eprintln!(
            "FIELD {} {} {:02x?}",
            f.tag,
            f.value.len(),
            &f.value[..f.value.len().min(48)]
        );
    }
}

/// Turns a call reply's fields into a [`CallResult`]. Shared with the async
/// driver.
/// Delta operations (spec TBL-10).
///
/// A reply does not resend a table the call sent; it sends the *edits* ABAP
/// made to it, one field per edit. Each carries a 12-byte header of three
/// big-endian words: the operation, the 1-based position of the table among
/// the tables the call sent, and the 1-based row the operation targets.
///
/// Measured against `Z_ERPL_TABLE_OPS`, which leaves a two-row `TABLES`
/// parameter in each of these ways (`bindings/pyrfc/abap/`):
///
/// | ABAP | field | header |
/// |---|---|---|
/// | `APPEND ls_row` ×3 | `TableDeltaRowOp` ×3 | `(4, 1, 3)`, `(4, 1, 4)`, `(4, 1, 5)` |
/// | `DELETE .. INDEX 1` | `TableDeltaDelete` | `(5, 1, 1)` |
/// | `APPEND INITIAL LINE` | `TableDeltaRowOp` | `(6, 1, 3)` |
/// | `INSERT .. INDEX 1` | `TableDeltaRowOp` | `(6, 1, 1)` |
/// | modify row 1 | `TableDeltaRowOp` | `(7, 1, 1)` |
///
/// So the third word is a row *position*, not a row count -- reading it as a
/// total made an append look like a whole-table size, which happened to agree
/// for the one-row case the earlier code was written against and disagreed
/// everywhere else.
const DELTA_OP_APPEND: usize = 4;
const DELTA_OP_DELETE: usize = 5;
const DELTA_OP_INSERT: usize = 6;
const DELTA_OP_MODIFY: usize = 7;
/// The one whole-table shape: the block replaces the table's content, which
/// then arrives through the ordinary header and content tags rather than as
/// `TableDeltaRow`. `/BODS/RFC_READ_TABLE` answers this way.
const DELTA_OP_REPLACE_STREAMED: usize = 0x0a;

/// A table the call sent, being rebuilt from the edits the reply carries.
struct DeltaTable {
    name: String,
    row_bytes: usize,
    rows: Vec<Vec<u8>>,
}

/// Widest alignment an ABAP structure pads a row to.
///
/// A row arriving shorter than its declared width is padded back only when the
/// shortfall is less than this: beyond it, the row is a different shape rather
/// than a padded one, and accepting it would put a wrongly-sized row into a
/// table every consumer then slices at fixed offsets.
const MAX_ROW_ALIGNMENT: usize = 8;

/// The three big-endian words of a delta header (spec TBL-10).
fn delta_header(field: &Field<'_>) -> Result<(usize, usize, usize)> {
    if field.value.len() < 12 {
        return Err(Error::UnexpectedRecord {
            during: "table delta",
            got: format!("{}-byte block header", field.value.len()),
        });
    }
    let word = |i: usize| {
        u32::from_be_bytes([
            field.value[i],
            field.value[i + 1],
            field.value[i + 2],
            field.value[i + 3],
        ]) as usize
    };
    Ok((word(0), word(4), word(8)))
}

/// The table an operation targets, started from the rows the call sent.
///
/// A delta names no table: it is identified by its position among the tables
/// that went out, and the rows it edits are that input's.
fn delta_table<'a>(
    deltas: &'a mut std::collections::BTreeMap<usize, DeltaTable>,
    index: usize,
    sent_tables: &[TableInput],
) -> Result<&'a mut DeltaTable> {
    if !deltas.contains_key(&index) {
        let input = index
            .checked_sub(1)
            .and_then(|i| sent_tables.get(i))
            .ok_or_else(|| Error::UnexpectedRecord {
                during: "table delta",
                got: format!(
                    "block for input table {index}, but the call sent {}",
                    sent_tables.len()
                ),
            })?;
        deltas.insert(
            index,
            DeltaTable {
                name: input.name.clone(),
                row_bytes: input.row_bytes,
                rows: erpl_proto_wire::arfc::encode_rows(input),
            },
        );
    }
    Ok(deltas.get_mut(&index).expect("just inserted"))
}

/// Applies one edit, refusing a row position the table does not have.
///
/// Out of range means the operations were understood wrongly, and applying
/// them anyway yields a table that is plausible and wrong -- rows shifted by
/// one, or silently short. That is the failure this whole path exists to
/// prevent, so it is reported instead.
fn apply_delta(table: &mut DeltaTable, op: usize, row: usize, value: Option<&[u8]>) -> Result<()> {
    let out_of_range = |limit: usize| Error::TableDelta {
        name: table.name.clone(),
        declared_rows: row,
        got_rows: limit,
    };
    // A row that is not the table's row width belongs to a different table, or
    // to a shape this does not understand. Storing it anyway puts a row of the
    // wrong length into a table that declares one width, and every consumer
    // downstream then slices it at the wrong offsets.
    //
    // But the declared width is the row *padded* to its alignment, and the
    // server sends the fields without that padding (spec TBL-1) --
    // `S_APCRFC_ALIGNMENT`'s `TAB2` declares 32 and 29 arrives. The same
    // distinction already caught `decode_auto` out, where comparing against
    // the padded width sent every such row down the single-byte path and
    // returned plausible mojibake.
    //
    // The shortfall is trailing padding beyond the last field, so no field
    // occupies it and restoring it is lossless: the row is padded back to the
    // declared width and every offset stays where the consumer expects. The
    // bound is what keeps this from swallowing corruption -- alignment padding
    // cannot exceed the largest ABAP alignment, so a row shorter than that is
    // a different shape, not a padded one.
    let mut padded;
    let value = match value {
        Some(bytes) if bytes.len() == table.row_bytes => Some(bytes),
        Some(bytes)
            if bytes.len() < table.row_bytes
                && table.row_bytes - bytes.len() < MAX_ROW_ALIGNMENT =>
        {
            padded = bytes.to_vec();
            padded.resize(table.row_bytes, 0);
            Some(padded.as_slice())
        }
        Some(bytes) => {
            return Err(Error::UnexpectedRecord {
                during: "table delta",
                got: format!(
                    "a {}-byte row for {}, whose rows are {} bytes",
                    bytes.len(),
                    table.name,
                    table.row_bytes
                ),
            })
        }
        None => None,
    };
    match op {
        DELTA_OP_APPEND | DELTA_OP_INSERT => {
            let value = value.unwrap_or_default().to_vec();
            // An append reports the position the row lands in, so for an
            // append it can only ever be one past the end.
            let limit = table.rows.len() + 1;
            if row < 1 || row > limit || (op == DELTA_OP_APPEND && row != limit) {
                return Err(out_of_range(table.rows.len()));
            }
            table.rows.insert(row - 1, value);
        }
        DELTA_OP_MODIFY => {
            if row < 1 || row > table.rows.len() {
                return Err(out_of_range(table.rows.len()));
            }
            table.rows[row - 1] = value.unwrap_or_default().to_vec();
        }
        DELTA_OP_DELETE => {
            if row < 1 || row > table.rows.len() {
                return Err(out_of_range(table.rows.len()));
            }
            table.rows.remove(row - 1);
        }
        op => {
            return Err(Error::UnexpectedRecord {
                during: "table delta",
                got: format!("unknown delta operation {op} for {}", table.name),
            })
        }
    }
    Ok(())
}

/// Opens a whole-table replacement (`TableDeltaReplace`, spec TBL-10).
fn open_replace_table(field: &Field<'_>, sent_tables: &[TableInput]) -> Result<Table> {
    let (op, index, _) = delta_header(field)?;
    let input = index
        .checked_sub(1)
        .and_then(|i| sent_tables.get(i))
        .ok_or_else(|| Error::UnexpectedRecord {
            during: "table delta",
            got: format!(
                "block for input table {index}, but the call sent {}",
                sent_tables.len()
            ),
        })?;
    if op != DELTA_OP_REPLACE_STREAMED {
        return Err(Error::UnexpectedRecord {
            during: "table delta",
            got: format!("unknown replace operation {op} for {}", input.name),
        });
    }
    // A streamed block declares its own row width in an ordinary TableHeader,
    // which must win.
    Ok(Table {
        row_len: 0,
        ..Table::empty(input.name.clone())
    })
}

pub(crate) fn decode_call_result(
    fields: &[Field<'_>],
    meta: Option<&crate::meta::FunctionMeta>,
    sent_tables: &[TableInput],
) -> Result<CallResult> {
    // An ABAP exception is reported the same way a failed logon is
    // (spec PRO-10), so it must be checked before the results are read.
    //
    // A classic ABAP EXCEPTION arrives as an exception KEY with no
    // AbapErrorMessage at all; keying only on the message let such a
    // failure through as a successful call with no results, which is the
    // worst kind of wrong. Any of the error tags means failure.
    let first = |tag: Tag| {
        fields
            .iter()
            .find(|f| f.tag == tag)
            .map(|f| decode_text(f.value))
    };
    // A declared exception names itself in the key. A runtime failure does
    // not, and carries the dump's name in AbapRuntimeId instead --
    // `COMPUTE_INT_ZERODIVIDE` for a division by zero -- which is what the
    // reference reports as the key, and what a caller switching on it expects
    // to find.
    let declared = first(Tag::ABAP_EXCEPTION_KEY);
    let dump = declared.is_none();
    let key = declared.or_else(|| first(Tag::ABAP_RUNTIME_ID));
    // In tag order, not field order. A reply carries the T100 identity before
    // the rendered text, so taking whichever came first gave the message
    // *template* -- "&STRING&: &STRING&" -- where the server had also sent
    // "Division by 0 (type I or INT8)" a few fields later. The rendered text
    // is what the message is; the T100 fields stay in `detail`.
    let message = first(Tag::ABAP_ERROR_MESSAGE)
        .or_else(|| first(Tag::ABAP_T100_TEXT))
        .or_else(|| first(Tag::ABAP_MESSAGE_V1));
    if key.is_some() || message.is_some() {
        // Spec PRO-10a: the T100 identity travels as its own fields, so it
        // is kept apart from the rendered text rather than parsed back out
        // of it.
        let text_of = |tag: Tag| {
            fields
                .iter()
                .find(|f| f.tag == tag)
                .map(|f| decode_text(f.value).trim().to_string())
                .unwrap_or_default()
        };
        let mut detail = crate::error::AbapMessage {
            class: text_of(Tag::ABAP_MESSAGE_CLASS),
            ty: text_of(Tag::ABAP_MESSAGE_TYPE),
            number: text_of(Tag::ABAP_MESSAGE_NUMBER),
            v1: text_of(Tag::ABAP_MESSAGE_V1),
            v2: text_of(Tag::ABAP_MESSAGE_V2),
            v3: text_of(Tag::ABAP_MESSAGE_V3),
            v4: text_of(Tag::ABAP_MESSAGE_V4),
        };
        // "No T100 message" is sent as a placeholder, not as absent fields.
        // Every error reply carries a message class, and there are two the
        // reference reports as no message at all -- measured against it on
        // a4h, `bindings/node-rfc/examples/run_both.sh`:
        //
        //   DO/410 with the unsubstituted variable `&STRING&`, which arrives
        //   on the metadata lookup's own `NOT_FOUND` reply and on a plain
        //   `RAISE` alike; and
        //
        //   00/341, the ABAP runtime's generic short-dump wrapper, whose
        //   variable is the dump's own name -- `DYNPRO_SEND_IN_BACKGROUND`
        //   for `STFC_SAPGUI`. Nothing is lost by dropping it: that name is
        //   already the `key`, from `AbapRuntimeId`.
        //
        // Reported verbatim either does real damage, because both are type
        // `X`: a caller reading the type to decide whether the conversation
        // survived (spec PRO-12) throws away a connection that is still good,
        // and a dump is reported as a message that was never raised.
        //
        // And a third, measured against SAP's PyRFC over `RFC_RAISE_ERROR`: a
        // message whose type ABAP does not have. `MESSAGETYPE=0` arrives as
        // SR/006 typed `0`; the reference reports it as a short dump (code 3,
        // key `MESSAGE_TYPE_UNKNOWN`) with no T100 identity at all.
        let invalid_type = !detail.ty.is_empty()
            && !matches!(detail.ty.as_str(), "A" | "E" | "I" | "S" | "W" | "X");
        // DO/410's variable is `&STRING&` on kernel 7.58 and `STRING` on 816
        // (a4h's November 2026 update): the same placeholder, and a short
        // dump carries it too -- `COMPUTE_INT_ZERODIVIDE`, which SAP's library
        // reports as code 3 with no message (`oracle/abi_after_message.c`).
        let placeholder = (detail.class == "DO"
            && detail.number == "410"
            && matches!(detail.v1.as_str(), "&STRING&" | "STRING"))
            || (detail.class == "00" && detail.number == "341")
            || invalid_type;
        if placeholder {
            detail = crate::error::AbapMessage::default();
        }
        return Err(Error::AbapException {
            key: key.unwrap_or_default(),
            message: message.unwrap_or_else(|| "no diagnostic text".into()),
            detail,
            dump,
        });
    }

    // Results arrive as ParameterName/ParameterValue pairs, then tables as
    // TableName / TableRowCount / TableHeader / TableContent* runs
    // (spec PRO-8).
    let mut out = CallResult::default();
    let mut pending: Option<String> = None;
    let mut table: Option<Table> = None;
    // Tables the call sent, being rebuilt from the edits the reply carries,
    // keyed by their position among the tables that went out. Kept as a map
    // rather than as "the table currently open" because the edits for several
    // tables interleave freely in one section.
    let mut deltas: std::collections::BTreeMap<usize, DeltaTable> =
        std::collections::BTreeMap::new();
    // The operation whose row has not arrived yet.
    let mut pending_delta: Option<(usize, usize, usize)> = None;
    // Spec DEEP-1: the section's XML arrives split at arbitrary points, so
    // it is concatenated and parsed once the closing bracket arrives.
    let mut deep_xml: Option<String> = None;

    // Completes whichever named or streamed table is open.
    fn flush(out: &mut CallResult, table: &mut Option<Table>) {
        if let Some(finished) = table.take() {
            out.tables.push(finished);
        }
    }

    for field in fields {
        match field.tag {
            // Spec TBL-10: a table the call sent comes back as the edits ABAP
            // made to it, identified by its position among the tables that
            // went out rather than by name.
            Tag::TABLE_DELTA_ROW_OP => {
                flush(&mut out, &mut table);
                let (op, index, row) = delta_header(field)?;
                // An operation still waiting for its row means the previous
                // one never got it. Overwriting would drop that edit and
                // apply this one's row to the wrong place -- silently, and
                // one row out.
                if pending_delta.is_some() {
                    return Err(Error::UnexpectedRecord {
                        during: "table delta",
                        got: "a second operation before the first one's row".into(),
                    });
                }
                // The tag says a row follows, so the operation has to be one
                // that takes one. A delete here would be applied with an empty
                // row rather than reported.
                if !matches!(op, DELTA_OP_APPEND | DELTA_OP_INSERT | DELTA_OP_MODIFY) {
                    return Err(Error::UnexpectedRecord {
                        during: "table delta",
                        got: format!("operation {op} on a record that carries a row"),
                    });
                }
                // Resolved now, so a header naming a table the call never sent
                // is reported here rather than at the row.
                delta_table(&mut deltas, index, sent_tables)?;
                pending_delta = Some((op, index, row));
            }
            Tag::TABLE_DELTA_DELETE => {
                flush(&mut out, &mut table);
                let (op, index, row) = delta_header(field)?;
                // No row follows this tag, so only the operation that needs no
                // row belongs on it. Anything else would insert or overwrite
                // with an empty row.
                if op != DELTA_OP_DELETE {
                    return Err(Error::UnexpectedRecord {
                        during: "table delta",
                        got: format!("operation {op} on a record that carries no row"),
                    });
                }
                let target = delta_table(&mut deltas, index, sent_tables)?;
                apply_delta(target, op, row, None)?;
            }
            Tag::TABLE_DELTA_REPLACE => {
                flush(&mut out, &mut table);
                table = Some(open_replace_table(field, sent_tables)?);
            }
            Tag::DEEP_SECTION => {
                match deep_xml.take() {
                    // The closing bracket: parse what accumulated.
                    Some(xml) => {
                        // Parsed once; the flat view is derived from the tree
                        // rather than parsed again from the text.
                        let tree = erpl_proto_wire::deep::parse_tree(&xml).map_err(Error::Deep)?;
                        out.deep.extend(tree.iter().map(erpl_proto_wire::deep::flatten));
                        out.deep_tree.extend(tree);
                    }
                    None => deep_xml = Some(String::new()),
                }
            }
            Tag::DEEP_CONTENT => {
                if let Some(xml) = deep_xml.as_mut() {
                    // Lossy rather than fatal: the section is UTF-8, and a
                    // byte we cannot read there must not discard the
                    // parameters around it.
                    xml.push_str(&String::from_utf8_lossy(field.value));
                }
            }
            // Every delta row belongs to the operation announced just before
            // it. One arriving on its own was previously folded into whatever
            // table happened to be open, or dropped when none was -- either
            // way a table came back plausible and wrong.
            Tag::TABLE_DELTA_ROW => {
                let (op, index, row) =
                    pending_delta.take().ok_or_else(|| Error::UnexpectedRecord {
                        during: "table delta",
                        got: "a row with no operation in front of it".into(),
                    })?;
                let target = delta_table(&mut deltas, index, sent_tables)?;
                apply_delta(target, op, row, Some(field.value))?;
            }
            Tag::TABLE_SECTION_END => flush(&mut out, &mut table),
            Tag::PARAMETER_NAME => pending = Some(decode_text(field.value)),
            Tag::PARAMETER_VALUE => {
                if let Some(name) = pending.take() {
                    let ty = meta
                        .and_then(|m| m.parameter(&name))
                        .map(|p| p.ty)
                        .unwrap_or(RfcType::Char);
                    // A value we cannot decode is reported, not guessed
                    // at: a packed decimal read as text looks like data.
                    // But it is reported per value rather than per call —
                    // failing the whole reply would discard every other
                    // parameter in it.
                    let value = decode_value(field.value, ty).unwrap_or(RfcValue::Undecoded {
                        ty,
                        bytes: field.value.to_vec(),
                    });
                    out.values.push((name.clone(), value.clone()));
                    out.params.push((name, crate::structure::render_field(&value)));
                }
            }
            Tag::TABLE_NAME => {
                flush(&mut out, &mut table);
                table = Some(Table::empty(decode_text(field.value)));
            }
            Tag::TABLE_HEADER => {
                // Two big-endian u32s: declared row width, then row count.
                //
                // Only the FIRST header after a TableName describes that
                // table. A reply can carry further headers with no
                // intervening name -- an echo of the input tables -- and
                // letting one overwrite the current table gives it another
                // table's row width, which then misaligns every row.
                if let Some(t) = table.as_mut() {
                    if t.row_len == 0 && field.value.len() >= 8 {
                        t.row_len = u32::from_be_bytes([
                            field.value[0],
                            field.value[1],
                            field.value[2],
                            field.value[3],
                        ]) as usize;
                        t.declared_rows = u32::from_be_bytes([
                            field.value[4],
                            field.value[5],
                            field.value[6],
                            field.value[7],
                        ]) as usize;
                        // The width is the server's to choose and every row
                        // is padded to it, so an absurd one is refused before
                        // a single row is: a 4 GiB header over a 2-byte row
                        // would otherwise allocate 4 GiB per row. The same
                        // cap the layouts observe (`MAX_ROW_BYTES`), and the
                        // table's share of the stream must not overflow.
                        if t.row_len > crate::structure::MAX_ROW_BYTES
                            || t.row_len.checked_mul(t.declared_rows).is_none()
                        {
                            t.undecodable = Some(crate::ImageBuf::new());
                        } else if t.rows.is_empty() {
                            t.rows = crate::Rows::new(t.row_len);
                        }
                    }
                }
            }
            Tag::TABLE_CONTENT => {
                if let Some(t) = table.as_mut() {
                    // Padded to the stride on receipt (spec TBL-1): the
                    // server sends the fields' extent under a wider header,
                    // and an image built by concatenation would be
                    // mis-strided from the second row on. A row wider than
                    // the stride is refused rather than cut; the table is
                    // then undecodable, which `rows()` reports.
                    if t.undecodable.is_none() && t.rows.push(field.value).is_err() {
                        t.undecodable = Some(crate::ImageBuf::from(field.value));
                    }
                    if t.row_len == 0 {
                        t.row_len = t.rows.stride();
                    }
                }
            }
            // Spec TBL-3: chunked content, which may be plain or
            // compressed. Accumulated raw; classified once the stream is
            // complete, since the header only appears at its start.
            //
            // Spec TBL-11: the same `0x0304` tag also carries a *third*
            // form — one field per row, holding the row image with its
            // trailing zero bytes stripped. `BICS_PROV_GET_INITIAL_STATE`
            // answers `E_T_STATE_FREE_CHARS` (rows of one INT4) as
            // twenty-two fields of two or three bytes each: `07 00` is
            // row `07 00 00 00`. Concatenated as a stream those bytes
            // split into garbage rows, and the table silently comes out
            // empty — which surfaced three calls later as a server-side
            // dump. A field that opens an LZH stream carries the
            // compression header in its first sixteen bytes; one that
            // does not, and fits within a declared row, is a row.
            Tag::TABLE_COMPRESSED | Tag::TABLE_COMPRESSED_CHUNK => {
                if let Some(t) = table.as_mut() {
                    let opens_stream = !t.stream.is_empty()
                        || classify_table_stream(field.value) != TableStream::Plain;
                    if !opens_stream && t.row_len > 0 && field.value.len() <= t.row_len {
                        // `push` pads the stripped tail back to the stride; a
                        // refusal (a stride that changed under it) makes the
                        // table undecodable rather than one row short.
                        if t.undecodable.is_none() && t.rows.push(field.value).is_err() {
                            t.undecodable = Some(crate::ImageBuf::from(field.value));
                        }
                    } else {
                        t.stream.extend_from_slice(field.value);
                    }
                }
            }
            _ => {}
        }
    }
    flush(&mut out, &mut table);
    if pending_delta.is_some() {
        return Err(Error::UnexpectedRecord {
            during: "table delta",
            got: "an operation with no row after it".into(),
        });
    }

    // Every table the call sent comes back, whether or not the reply carried
    // edits for it: silence means ABAP left it alone, and returning nothing
    // for an untouched TABLES parameter loses rows the caller still holds.
    for (i, input) in sent_tables.iter().enumerate() {
        let (row_bytes, rows) = match deltas.remove(&(i + 1)) {
            Some(d) => (d.row_bytes, d.rows),
            // The reply already carried a table under this name, so that is
            // the table's content and the rows we sent are superseded. Adding
            // the sent copy as well would return the parameter twice.
            None if out.tables.iter().any(|t| t.name == input.name) => continue,
            None => (input.row_bytes, erpl_proto_wire::arfc::encode_rows(input)),
        };
        out.tables.push(Table {
            row_len: row_bytes,
            declared_rows: rows.len(),
            rows: crate::Rows::from_rows(row_bytes, rows)?,
            ..Table::empty(input.name.clone())
        });
    }

    for t in &mut out.tables {
        t.finish_stream();
    }
    Ok(out)
}

impl Connection {
    /// Invokes a function, padding inputs to the widths its interface declares
    /// and returning every output parameter.
    ///
    /// This is the ergonomic entry point: `call` requires the caller to know
    /// the field widths and to name the outputs, which is exactly the knowledge
    /// the metadata layer already has.
    pub fn invoke(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
    ) -> Result<CallResult> {
        let meta = self.describe(function)?;
        if self.wants_basxml(&meta) {
            let typed: Vec<(String, RfcValue)> = imports
                .iter()
                .map(|(n, v)| (n.to_string(), v.clone().into()))
                .collect();
            return self.invoke_basxml(&meta.clone(), &typed, &[]);
        }
        let encoded = self.encode_parameters(function, imports)?;

        let outputs = self.requested_outputs(&meta);
        match self.call_encoded(function, &encoded, &outputs, Some(&meta)) {
            // Request-side staleness (spec: `docs/plan-metadata-cache.md`):
            // the self-heal path inside `exchange_call_with_tables` already
            // evicted and re-described, but the reply still would not decode
            // against the fresh metadata either -- meaning the stale meta
            // mis-*encoded* this request. Gated on `self_heal_exhausted`
            // rather than on `is_metadata_mismatch(&e)` alone: a `WireDesync`/
            // `Pro` error from `collect_fields` has the same shape but occurs
            // *before* self-heal ever runs, so nothing has been evicted and
            // nothing confirms staleness -- retrying that would re-issue the
            // business call on a bare wire desync. Opt-in only: retrying
            // re-issues the business call, so
            // [`Connection::set_retry_on_stale_metadata`] must have been
            // turned on, which a caller should do only for a
            // read-only/idempotent function module.
            Err(_) if self.retry_on_stale_metadata && self.self_heal_exhausted => {
                let meta = self.describe(function)?;
                let encoded = self.encode_parameters(function, imports)?;
                let outputs = self.requested_outputs(&meta);
                self.call_encoded(function, &encoded, &outputs, Some(&meta))
            }
            other => other,
        }
    }

    /// Opts into re-issuing a call once when a metadata-mismatch-shaped
    /// decode failure survives the self-heal re-decode (request-side
    /// staleness: the stale meta mis-encoded the request itself, not just
    /// the reply's typing). Off by default, because a retry re-issues the
    /// business call -- turn this on only for a connection used for
    /// read-only/idempotent function modules, where double-execution is not
    /// a risk. See [`Connection::invoke`] and `docs/plan-metadata-cache.md`.
    pub fn set_retry_on_stale_metadata(&mut self, retry: bool) {
        self.retry_on_stale_metadata = retry;
    }

    /// Leaves these outputs out of `RequestedOutput` on every call of
    /// `function` until [`Connection::clear_not_requested`] (spec PRO-8a),
    /// on every invoke path of this blocking driver. [`crate::AsyncConnection`]
    /// has no equivalent yet and always requests every output.
    ///
    /// Bound to the function so that nothing else is affected: the core makes
    /// calls of its own in the middle of a caller's -- interface and decimal
    /// scale lookups -- and a name like `DFIES_WA` excluded there would cache
    /// a wrong scale for every later call.
    ///
    /// ABAP can tell: an export that was not requested answers `IS REQUESTED`
    /// false, and a module may do less, or something else, because of it. The
    /// reply then carries nothing for those names; what a reader sees there
    /// is the binding's business (SAP's libraries show the initial value, and
    /// a table's own rows). Names match exactly, as in SAP's library, and one
    /// the interface does not declare changes nothing. Excluding every output
    /// sends no `RequestedOutput` at all, which ABAP reads as "nothing", not
    /// "everything".
    ///
    /// This only stops a parameter being *requested*. Whether it is also
    /// *sent* -- SAP's library does not send an inactive table -- is decided
    /// by what the caller passes.
    #[cfg(test)]
    pub(crate) fn set_not_requested(&mut self, function: &str, names: impl IntoIterator<Item = String>) {
        self.not_requested = Some((function.to_ascii_uppercase(), names.into_iter().collect()));
    }

    /// Requests every output again.
    #[cfg(test)]
    pub(crate) fn clear_not_requested(&mut self) {
        self.not_requested = None;
    }

    /// Runs `f` -- one call -- with these outputs of `function` not
    /// requested (spec PRO-8a), and puts back whatever exclusion was there
    /// before however `f` ends, a panic included. The core's own lookups made
    /// during the call are unaffected (see [`Connection::set_not_requested`]).
    ///
    /// This only stops outputs being *requested*. Whether a table or a
    /// structure is also *sent* is the caller's choice of what to pass; SAP's
    /// libraries send neither for a parameter they were told not to request.
    /// [`crate::AsyncConnection`] has no equivalent yet.
    pub fn with_not_requested<R>(
        &mut self,
        function: &str,
        names: impl IntoIterator<Item = String>,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let scoped = Some((function.to_ascii_uppercase(), names.into_iter().collect()));
        self.scoped_exclusion(scoped, f)
    }

    /// Runs one of the core's own lookups with the caller's exclusion set
    /// aside: a structure layout or a decimal scale fetched through
    /// `DDIF_FIELDINFO_GET` must request everything even while a caller's
    /// call of that same function excludes `DFIES_TAB`, or a wrong layout is
    /// cached for good.
    pub(crate) fn lookup<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        self.scoped_exclusion(None, f)
    }

    /// Sets the exclusion for the length of `f`, then restores the previous
    /// one -- from a drop guard, so a panic restores it too.
    fn scoped_exclusion<R>(
        &mut self,
        scoped: Option<(String, Vec<String>)>,
        f: impl FnOnce(&mut Self) -> R,
    ) -> R {
        struct Restore<'a> {
            conn: &'a mut Connection,
            saved: Option<Option<(String, Vec<String>)>>,
        }
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                if let Some(saved) = self.saved.take() {
                    self.conn.not_requested = saved;
                }
            }
        }
        let saved = std::mem::replace(&mut self.not_requested, scoped);
        let guard = Restore { conn: self, saved: Some(saved) };
        f(&mut *guard.conn)
    }

    /// The `RequestedOutput` names for a call: every output the interface
    /// declares, less the ones the caller excluded.
    fn requested_outputs(&self, meta: &crate::meta::FunctionMeta) -> Vec<String> {
        let excluded: &[String] = match &self.not_requested {
            Some((function, names)) if function.eq_ignore_ascii_case(&meta.name) => names,
            _ => &[],
        };
        meta.output_names()
            .into_iter()
            .filter(|name| !excluded.iter().any(|n| n == name))
            .map(str::to_string)
            .collect()
    }

    /// Invokes a function with a Rust struct for input and output.
    ///
    /// Field names map to ABAP parameter names case-insensitively, so
    /// `struct Request { requtext: String }` supplies `REQUTEXT`.
    pub fn call_typed<I, O>(&mut self, function: &str, input: &I) -> Result<O>
    where
        I: serde::Serialize,
        O: serde::de::DeserializeOwned,
    {
        let params = crate::ser::to_params(input)?;
        let borrowed: Vec<(&str, RfcValue)> = params
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone()))
            .collect();
        let result = self.invoke(function, &borrowed)?;
        crate::ser::from_result(&result)
    }

    /// The conversation ID the server assigned (spec APPC-3).
    ///
    /// It identifies the ABAP session behind this connection, and stays the
    /// same for its whole life — which is what makes several calls on one
    /// connection share ABAP context rather than each getting a fresh one.
    pub fn session_id(&self) -> String {
        self.transport.conversation_id_display()
    }

    /// Encodes each parameter against its declared type.
    ///
    /// Text is padded to the declared width and integers become binary;
    /// sending an integer as text is rejected by the server with "Incorrect
    /// field length". An unknown parameter goes as text so that ABAP produces
    /// the complaint, which reads better than anything invented here.
    pub(crate) fn encode_parameters(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let meta = self.describe(function)?;
        self.encode_call_parameters(&meta, imports)
    }

    /// Invokes a function with tables the caller has already built.
    ///
    /// [`Connection::invoke_with_tables`] takes row widths from metadata and
    /// text rows, which does not fit every table: `ARFC_DEST_SHIP` carries
    /// binary rows whose layout the caller knows.
    pub fn invoke_with_table_inputs(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
        tables: &[TableInput],
    ) -> Result<CallResult> {
        let meta = self.describe(function)?;
        if self.wants_basxml(&meta) {
            let typed: Vec<(String, RfcValue)> = imports
                .iter()
                .map(|(n, v)| (n.to_string(), v.clone().into()))
                .collect();
            return self.invoke_basxml(&meta.clone(), &typed, tables);
        }
        let encoded = self.encode_parameters(function, imports)?;
        let outputs = self.requested_outputs(&meta);
        let payload = build_call_message_with_tables(function, &encoded, &outputs, tables)?;
        self.exchange_call_with_tables(payload, Some(&meta), tables)
    }

    /// Whether this call should be serialized as basXML.
    ///
    /// The server decides per function module (spec BXML-10) and the caller
    /// may only veto, which is what the reference does: `RfcEnableBASXML` can
    /// turn it on for a module the server has not flagged, but nothing turns
    /// it on for a module the server will not accept it for.
    fn wants_basxml(&self, meta: &crate::meta::FunctionMeta) -> bool {
        meta.basxml && self.saved_basxml != Some(false)
    }

    /// Invokes a function whose calls the server serializes as basXML.
    fn invoke_basxml(
        &mut self,
        meta: &crate::meta::FunctionMeta,
        imports: &[(String, RfcValue)],
        tables: &[TableInput],
    ) -> Result<CallResult> {
        let mut named: Vec<String> = imports.iter().map(|(n, _)| n.clone()).collect();
        named.extend(tables.iter().map(|t| t.name.clone()));
        let layouts = self.resolve_layouts(meta, &named)?;
        // The scale of every packed decimal being sent. Resolved here because
        // it needs the connection; `build_document` stays pure.
        let mut scales = std::collections::BTreeMap::new();
        for (name, _) in imports {
            if let Some(parameter) = meta.parameter(name) {
                if parameter.ty == RfcType::Bcd && !parameter.ref_type.is_empty() {
                    let scale = self.describe_element_scale(&parameter.ref_type)?;
                    scales.insert(parameter.name.clone(), scale);
                }
            }
        }
        let document = crate::basxml::build_document(meta, &layouts, &scales, imports, tables)?;
        let outputs = self.requested_outputs(meta);
        let payload = build_call_message_basxml(&meta.name, &outputs, &document)?;
        self.exchange_call_with_tables(payload, Some(meta), tables)
    }

    /// Invokes a function with deep structures as well as tables and scalars.
    ///
    /// Spec DEEP-1: a deep structure — one carrying a `STRING`, `XSTRING` or
    /// nested table — cannot be sent as a flat image. It has its own XML
    /// section, so it is a separate argument rather than another import.
    pub fn invoke_with_deep(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
        tables: &[TableInput],
        deep: &[DeepInput],
    ) -> Result<CallResult> {
        let meta = self.describe(function)?;
        let encoded = self.encode_parameters(function, imports)?;
        let outputs = self.requested_outputs(&meta);
        let payload = build_call_message_full(function, &encoded, &outputs, tables, deep)?;
        self.exchange_call_with_tables(payload, Some(&meta), tables)
    }

    /// Invokes a function with input tables as well as scalars.
    ///
    /// Table rows are padded from the interface, so a caller passes text.
    pub fn invoke_with_tables(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
        tables: &[(&str, Vec<String>)],
    ) -> Result<CallResult> {
        let meta = self.describe(function)?;
        let encoded = self.encode_parameters(function, imports)?;

        let mut inputs = Vec::with_capacity(tables.len());
        for (name, rows) in tables {
            let row_bytes = meta
                .parameter(name)
                .map(|p| p.length_bytes as usize)
                .ok_or_else(|| Error::UnexpectedRecord {
                    during: "invoke_with_tables",
                    got: format!("{function} has no table parameter {name}"),
                })?;
            inputs.push(TableInput {
                name: name.to_string(),
                rows: TableRows::Text(rows.clone()),
                row_bytes,
            });
        }

        let outputs = self.requested_outputs(&meta);
        let payload = build_call_message_with_tables(function, &encoded, &outputs, &inputs)?;
        self.exchange_call_with_tables(payload, Some(&meta), &inputs)
    }

    /// Sends a built call message and decodes the reply.
    fn exchange_call(
        &mut self,
        payload: Vec<u8>,
        meta: Option<&crate::meta::FunctionMeta>,
    ) -> Result<CallResult> {
        self.exchange_call_with_tables(payload, meta, &[])
    }

    /// As [`Connection::exchange_call`], told which tables the call sent.
    ///
    /// Spec TBL-10: those come back as a delta rather than in full, so decoding
    /// the reply needs the rows that went out.
    fn exchange_call_with_tables(
        &mut self,
        payload: Vec<u8>,
        meta: Option<&crate::meta::FunctionMeta>,
        sent_tables: &[TableInput],
    ) -> Result<CallResult> {
        // Cleared up front: a failure below this point (a transport error, a
        // `WireDesync`/`Pro` from `collect_fields`) happens before self-heal
        // ever runs, so it must not be mistaken by `invoke`'s opt-in retry for
        // "self-heal ran and confirmed staleness".
        self.self_heal_exhausted = false;

        // One exchange is one call, which is why a metadata lookup counts: it
        // reaches here through the same path, exactly as the reference's does.
        // The depth guard keeps a *nested* lookup -- self-heal re-describing
        // inside this decode, say -- from also being charged to this call's
        // total, while still counting as a call of its own.
        let outermost = self.exchange_depth.load(std::sync::atomic::Ordering::Relaxed) == 0;
        // Both are restored on drop, so every exit -- an early return for a
        // basXML reply, an ABAP exception, a `?` on a wire error -- leaves the
        // depth right and still records the time the call took.
        let _total = crate::throughput::TotalGuard::new(&self.throughput, outermost);
        let _depth = DepthGuard::enter(self.exchange_depth.clone());
        if let Some(t) = self.throughput.as_ref() {
            t.record_call();
        }

        // The transport reports what actually reached the wire, so a send that
        // failed on a broken pipe counts nothing, and one that failed after
        // some of its fragments were accepted counts those. Recording
        // `payload.len()` up front would claim traffic that never happened;
        // recording it only on success would lose traffic that did.
        let mut wrote = 0usize;
        let sent = crate::throughput::timed!(
            self.throughput,
            add_network_write,
            self.transport.send_record_counted(&payload, &mut wrote)
        );
        // Active only once the whole request is out: a cancel before that
        // would precede the request on the wire, which nobody has measured
        // and which cancels nothing. While the request is still being written
        // a cancel is refused as not yet in flight.
        if sent.is_ok() {
            self.call_active.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if let Some(t) = self.throughput.as_ref() {
            t.record_sent(wrote);
        }
        // Not `network read`: this blocks for the request crossing the wire,
        // ABAP running, and the reply coming back, and nothing tells us where
        // one ends (see `crate::throughput`). Timed by hand rather than with
        // `timed!` because the body needs `&mut self`, which the macro's
        // borrow of `self.throughput` would rule out.
        let waited = self.throughput.clone().map(|_| crate::throughput::now());
        let data = sent.and_then(|()| self.recv_reply_serving_callbacks());
        // The final reply record is in (or the call failed): nothing left to
        // cancel from here on.
        self.call_active.store(false, std::sync::atomic::Ordering::SeqCst);
        if let (Some(t), Some(waited)) = (self.throughput.as_ref(), waited) {
            t.add_reply_wait(waited.elapsed());
        }
        let data = data?;
        if let Some(t) = self.throughput.as_ref() {
            t.record_received(data.len());
        }

        let fields = crate::throughput::timed!(
            self.throughput,
            add_deserialization,
            ProReader::new(&data).and_then(|r| r.collect_fields())
        )
        .map_err(|e| wire_error(&data, e))?;
        dump_fields(&fields);

        // A basXML reply carries its values in the document, not in parameter
        // fields (spec BXML-1). The TLV parse above is still metadata-free --
        // the section is three ordinary fields to it -- so the self-heal
        // invariant is untouched; only the typing below differs.
        if let Some(document) = basxml_payload(&fields)? {
            let meta = meta.ok_or_else(|| Error::Unsupported {
                feature: "basxml",
                detail: "a basXML reply arrived for a call made without metadata".into(),
            })?;
            return self.decode_basxml_result(&fields, meta, &document);
        }

        let (mut result, healed_meta) = self.decode_with_self_heal(&fields, meta, sent_tables)?;
        let scale_meta = healed_meta.as_deref().or(meta);
        if let Some(meta) = scale_meta {
            self.scale_packed_decimals(meta, &mut result)?;
        }
        Ok(result)
    }

    /// Types a basXML reply, resolving whatever row layouts it needs.
    ///
    /// Packed decimals are *not* re-scaled here: ABAP already wrote them at
    /// their declared scale as text (spec BXML-12), and scaling again would
    /// move the point a second time.
    fn decode_basxml_result(
        &mut self,
        fields: &[Field<'_>],
        meta: &crate::meta::FunctionMeta,
        document: &[u8],
    ) -> Result<CallResult> {
        dump_basxml("reply", &meta.name, document);
        let parsed = crate::throughput::timed!(
            self.throughput,
            add_deserialization,
            erpl_proto_wire::basxml::parse(document)
        )
        .map_err(|e| Error::Unsupported {
            feature: "basxml",
            detail: format!("reply document: {e}"),
        })?;
        let names: Vec<String> = parsed.params.iter().map(|p| p.name.clone()).collect();
        let layouts = self.resolve_layouts(meta, &names)?;

        let mut result = crate::throughput::timed!(
            self.throughput,
            add_deserialization,
            decode_call_result(fields, Some(meta), &[])
        )?;
        // The document's parameters replace anything the envelope implied: a
        // reply keeps a name-and-row-count stub for a TABLES parameter whose
        // rows live in the document, and taking both would return the table
        // twice, once empty.
        result.tables.clear();
        result.values.clear();
        result.params.clear();
        // `resolve_layouts` above is deliberately outside this span: it can
        // issue describe calls, and their network time is not deserialization.
        crate::throughput::timed!(
            self.throughput,
            add_deserialization,
            crate::basxml::document_into_result(&parsed, meta, &layouts, &mut result)
        )?;
        Ok(result)
    }

    /// Describes every row type a set of parameters needs, once each.
    fn resolve_layouts(
        &mut self,
        meta: &crate::meta::FunctionMeta,
        used: &[String],
    ) -> Result<std::collections::BTreeMap<String, std::sync::Arc<crate::structure::StructureMeta>>>
    {
        let mut layouts = std::collections::BTreeMap::new();
        // A worklist rather than a loop: a structure member that is itself a
        // structure (`STRU`, spec STR-6) needs its own layout to be imaged or
        // rendered, and its name is only known once the parent is described.
        // Being already in the map is the cycle guard.
        let mut pending = crate::basxml::required_layouts(meta, used);
        while let Some(ref_type) = pending.pop() {
            if layouts.contains_key(&ref_type) {
                continue;
            }
            let described = self.describe_structure(&ref_type)?;
            for field in &described.fields {
                if field.data_type == "STRU"
                    && !field.ref_type.is_empty()
                    && !layouts.contains_key(&field.ref_type)
                {
                    pending.push(field.ref_type.clone());
                }
            }
            layouts.insert(ref_type, described);
        }
        Ok(layouts)
    }

    /// Decodes a reply's already-collected fields, self-healing once on a
    /// metadata-mismatch-shaped failure (`docs/plan-metadata-cache.md`).
    ///
    /// Decode is metadata-free until this step (`ProReader::collect_fields`
    /// parses the TLV fields with no metadata at all), so a stale interface
    /// fails right here with the fields still in hand. That is what makes a
    /// safe self-heal possible: evict the cached interface, re-describe (a
    /// forced fresh fetch, since it was just evicted), and re-run the decode
    /// on the *same* fields with the fresh metadata -- no re-issue of the
    /// business call, so no double-execution risk even for a write FM.
    ///
    /// An ABAP exception is never treated as staleness: `decode_call_result`
    /// checks for one before it types any value, so it can only be a genuine
    /// business failure. If the re-decode still fails, the discrepancy is
    /// request-side (the stale meta mis-*encoded* the request rather than the
    /// reply being mis-typed); that is surfaced as an error by default, with
    /// the freshly-fetched metadata left cached so the *next* call is
    /// correct -- see [`Connection::set_retry_on_stale_metadata`] for the
    /// opt-in path that re-issues the call once instead.
    fn decode_with_self_heal(
        &mut self,
        fields: &[Field<'_>],
        meta: Option<&crate::meta::FunctionMeta>,
        sent_tables: &[TableInput],
    ) -> Result<(CallResult, Option<std::sync::Arc<crate::meta::FunctionMeta>>)> {
        // Timed here rather than around the caller's whole decode: the
        // self-heal path below re-describes, which is an RFC call, and a span
        // that wrapped it would charge one exchange's network time to another
        // exchange's CPU time.
        match crate::throughput::timed!(
            self.throughput,
            add_deserialization,
            decode_call_result(fields, meta, sent_tables)
        ) {
            Ok(result) => Ok((result, None)),
            Err(e) if meta.is_some() && crate::error::is_metadata_mismatch(&e) => {
                let name = meta.expect("checked Some above").name.clone();
                self.meta.invalidate_function(&name);
                let fresh = self.describe(&name)?;
                match crate::throughput::timed!(
                    self.throughput,
                    add_deserialization,
                    decode_call_result(fields, Some(&fresh), sent_tables)
                ) {
                    Ok(result) => Ok((result, Some(fresh))),
                    Err(e) => {
                        // Self-heal ran, evicted, and the fresh metadata
                        // still doesn't decode this reply: confirmed
                        // request-side staleness, the one condition
                        // `invoke`'s opt-in retry may act on.
                        self.self_heal_exhausted = true;
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Encodes a call's imports, scaling packed decimals by the DDIC element
    /// they refer to (spec VAL-6).
    ///
    /// The async driver keeps its own copy of this loop (`asynch.rs`,
    /// `encode_call_parameters`) because the scale lookup it needs is `.await`ed
    /// there and blocking here. That is the only difference: both resolve the
    /// scale, then hand it to `erpl_proto_wire::types::encode_value_scaled`, which
    /// applies it to a packed decimal and ignores it for everything else -- so
    /// the scale *rule* is single-sourced in the wire crate, and the only thing
    /// that can drift is the lookup's sync-vs-async shell.
    pub(crate) fn encode_call_parameters(
        &mut self,
        meta: &crate::meta::FunctionMeta,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
    ) -> Result<Vec<(String, Vec<u8>)>> {
        let mut encoded = Vec::with_capacity(imports.len());
        for (name, value) in imports {
            let value: RfcValue = value.clone().into();
            let (ty, length, ref_type) = match meta.parameter(name) {
                Some(p) => (p.ty, p.length_bytes, p.ref_type.clone()),
                None => (RfcType::String, 0, String::new()),
            };
            // Only a packed decimal has a scale to resolve; the lookup is
            // skipped otherwise. Propagate a failure rather than defaulting to
            // 0 (L-3): a describe that dies mid-call would otherwise encode the
            // BCD unscaled and silently send a value 10^scale too large. A
            // genuine no-scale element still resolves to Ok(0).
            let decimals = if ty == RfcType::Bcd && !ref_type.is_empty() {
                self.describe_element_scale(&ref_type)?
            } else {
                0
            };
            let bytes = erpl_proto_wire::types::encode_value_scaled(&value, ty, length, decimals)
                .map_err(Error::Value)?;
            encoded.push((name.to_string(), bytes));
        }
        Ok(encoded)
    }

    /// Places the decimal point in packed-decimal exports (spec VAL-6).
    ///
    /// Done after decoding rather than during it because the scale lives in
    /// the DDIC element the parameter refers to, which takes a call to read —
    /// and the decoder is a pure function over the reply's bytes.
    ///
    /// Skipping this makes the two directions disagree: a value decoded
    /// unscaled and re-encoded scaled grows by `decimals` digits every round
    /// trip, which is how ODP's 23-digit cursor pointer came to overflow its
    /// own 23-digit field.
    pub(crate) fn scale_packed_decimals(
        &mut self,
        meta: &crate::meta::FunctionMeta,
        result: &mut CallResult,
    ) -> Result<()> {
        for (name, value) in result.values.iter_mut() {
            let Some(parameter) = meta.parameter(name) else {
                continue;
            };
            if parameter.ty != RfcType::Bcd || parameter.ref_type.is_empty() {
                continue;
            }
            let RfcValue::Text(text) = value else { continue };
            // Propagate a lookup failure rather than defaulting to 0 (L-3):
            // leaving a BCD reply unscaled loses `scale` digits of precision,
            // which is how ODP's cursor pointer silently truncated. A genuine
            // no-scale element still resolves to Ok(0) and is skipped below.
            let decimals = self.describe_element_scale(&parameter.ref_type)?;
            if decimals == 0 {
                continue;
            }
            let scaled = erpl_proto_wire::types::scale_digits(text, decimals);
            *value = RfcValue::Text(scaled.clone());
            if let Some(entry) = result.params.iter_mut().find(|(n, _)| n == name) {
                entry.1 = scaled;
            }
        }
        Ok(())
    }

    /// Sends a pre-built RFC_PRO message and returns the raw reply payload.
    ///
    /// A low-level escape hatch: it bypasses the call encoder entirely, which
    /// makes it the tool for reproducing a captured record verbatim when
    /// diagnosing a divergence from the reference implementation.
    pub fn exchange_raw(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.transport.send_record(payload)?;
        let (_, data) = self.transport.recv_record("raw exchange")?;
        Ok(data)
    }

    /// Sends one record with no interpretation, for protocol investigation.
    pub fn send_raw(&mut self, payload: &[u8]) -> Result<()> {
        self.transport.send_record(payload)
    }

    /// A handle that cancels whatever call this connection is making, from
    /// another thread (spec CAN-1).
    ///
    /// Taken *before* the call starts, because `invoke` borrows the connection
    /// exclusively and the cancel has to happen while that borrow is
    /// outstanding. The thread in the call then returns [`Error::Canceled`].
    ///
    /// The conversation does not survive: the server answers the cancel and
    /// says nothing further, and the reference implementation invalidates its
    /// handle outright at this point. Reopen rather than reuse.
    ///
    /// `None` on a transport with no cancel record — a wsRFC connection —
    /// rather than a handle that silently does nothing.
    pub fn cancel_handle(&self) -> Result<Option<crate::transport::CancelHandle>> {
        Ok(self.transport.cancel_handle()?.map(|mut handle| {
            handle.conversation_open = self.conversation_open.clone();
            handle.call_active = self.call_active.clone();
            handle
        }))
    }

    /// Answers calls ABAP makes back into this client (`DESTINATION 'BACK'`)
    /// while one of its calls is in flight, for the function `meta` describes.
    ///
    /// Without a handler a callback ends the conversation and fails the call
    /// with [`Error::CallbackNotInstalled`], as SAP's library deallocates
    /// (spec CB-4). A handler that returns `Err` raises that failure in ABAP
    /// (CB-3); what ABAP makes of it decides the call's own outcome.
    ///
    /// Fails only if the scale of a packed-decimal parameter cannot be looked
    /// up: it is resolved now, since nothing can be described mid-call.
    pub fn install_callback(&mut self, meta: crate::meta::FunctionMeta, handler: CallbackHandler) -> Result<()> {
        let installed = InstalledCallback::new(meta, handler, |element| self.describe_element_scale(element))?;
        self.callbacks.insert(installed.function_name().to_ascii_uppercase(), installed);
        Ok(())
    }

    /// Removes the handler for `function`, returning whether there was one.
    pub fn remove_callback(&mut self, function: &str) -> bool {
        self.callbacks.remove(&function.to_ascii_uppercase()).is_some()
    }

    /// Receives the reply to the call just sent, answering any callbacks ABAP
    /// makes before it (spec CB-1).
    ///
    /// A reply never carries a `Function` field; a record that does is ABAP
    /// calling a function back. Read as the reply -- which is what happened
    /// before this existed -- it was a successful call with no outputs, and the
    /// conversation was left waiting for an answer that never came (CB-5).
    fn recv_reply_serving_callbacks(&mut self) -> Result<crate::ImageBuf> {
        loop {
            let data = self.recv_pro_message()?;
            let Some(function) = callback_function(&data)? else {
                return Ok(data);
            };
            let answer = self.answer_callback(&function, &data)?;
            let mut written = 0usize;
            self.transport.send_record_counted(&answer, &mut written)?;
        }
    }

    /// The answer to one callback: its exports, or the raise of its failure.
    fn answer_callback(&mut self, function: &str, data: &[u8]) -> Result<Vec<u8>> {
        let key = function.to_ascii_uppercase();
        let Some(mut installed) = self.callbacks.remove(&key) else {
            // CB-4: SAP's library deallocates rather than answering. The call
            // in flight ran in ABAP, so this is *not* `conversation_lost`,
            // which tells callers a call never ran and may be re-issued.
            let _ = self.transport.deallocate();
            self.conversation_open
                .store(false, std::sync::atomic::Ordering::SeqCst);
            return Err(Error::CallbackNotInstalled {
                function: function.to_string(),
            });
        };
        // Put the handler back whatever happens, so one failure does not
        // uninstall it for the rest of the connection.
        let answer = installed.answer(function, data);
        self.callbacks.insert(key, installed);
        answer
    }

    /// Records that the conversation has ended, for this connection and for
    /// any cancel handle taken from it.
    fn mark_conversation_over(&mut self) {
        self.conversation_lost = true;
        self.conversation_open
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the gateway has told us this conversation no longer exists.
    ///
    /// Once true the connection is unusable and only reopening helps. The call
    /// that provoked it never reached ABAP — the gateway refused to route it —
    /// so a caller that reconnects may safely re-issue that one call, which is
    /// not true of a call abandoned at a timeout.
    pub fn conversation_lost(&self) -> bool {
        self.conversation_lost
    }

    /// Reads one record with no interpretation, for protocol investigation.
    ///
    /// Pairs with [`Connection::exchange_raw`]: that one asks a question, this
    /// one answers "is the server still talking?" after a failure, which is
    /// how a session desync is told apart from a session that simply ended.
    /// The timeout stays in force afterwards: restoring it is the caller's,
    /// since only the caller knows what the connection's own budget was.
    pub fn recv_raw(&mut self, timeout: std::time::Duration) -> Result<(bool, Vec<u8>)> {
        self.set_io_timeout(timeout)?;
        let (kind, data) = self.transport.recv_record("raw receive")?;
        Ok((kind.carries_data(), data))
    }

    /// Closes the conversation politely.
    pub fn close(mut self) -> Result<()> {
        // Before the deallocate, so a cancel racing this one cannot slip a
        // record onto a socket that is on its way out.
        self.conversation_open
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.transport.deallocate()?;
        Ok(())
    }
}

/// Renders a typed value as text, for the convenience `params` view.
///
/// Trailing blanks are stripped: they are ABAP's fixed-width padding, not
/// content, and a caller comparing an echoed value against what it sent should
/// not have to know the declared width. The untrimmed bytes remain available
/// through `values`.

/// Decodes a field value, accepting both the ASCII used before codepage
/// negotiation and the UTF-16LE used after it (spec PRO-6).
pub(crate) fn decode_text(value: &[u8]) -> String {
    decode_text_auto(value).trim_end().to_string()
}

/// Produces the 16-byte session nonce.
///
/// The server echoes it back unchanged and does not appear to interpret it, so
/// it need only be distinct per conversation. Derived from the connection
/// parameters and the clock rather than a CSPRNG, to keep this crate
/// dependency-free; if it turns out to be security-relevant this must become a
/// proper random value.
pub(crate) fn derive_nonce(params: &ConnectionParams) -> [u8; 16] {
    let mut seed: u64 = 0xcbf2_9ce4_8422_2325;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    for byte in params
        .user
        .bytes()
        .chain(params.client.bytes())
        .chain(stamp.to_le_bytes())
    {
        seed ^= byte as u64;
        seed = seed.wrapping_mul(0x0000_0100_0000_01b3);
    }

    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&seed.to_le_bytes());
    out[8..].copy_from_slice(&seed.rotate_left(17).to_be_bytes());
    out
}

#[cfg(test)]
mod delta_tests {
    use super::*;
    use erpl_proto_wire::arfc::{TableInput, TableRows};

    fn field(tag: Tag, value: &[u8]) -> Field<'static> {
        Field {
            tag,
            value: Box::leak(value.to_vec().into_boxed_slice()),
        }
    }

    fn header(op: u32, index: u32, total: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&op.to_be_bytes());
        v.extend_from_slice(&index.to_be_bytes());
        v.extend_from_slice(&total.to_be_bytes());
        v
    }

    fn sent(name: &str, rows: &[&[u8]]) -> TableInput {
        TableInput {
            name: name.to_string(),
            rows: TableRows::Raw(rows.iter().map(|r| r.to_vec()).collect()),
            row_bytes: 4,
        }
    }

    /// Spec TBL-10: a table the call sent comes back as an append delta, whose
    /// rows follow the ones that went out.
    #[test]
    fn append_delta_keeps_the_rows_the_call_sent() {
        let inputs = [sent("RFCTABLE", &[b"aaaa", b"bbbb"])];
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_ROW_OP, &header(4, 1, 3)),
            field(Tag::TABLE_DELTA_ROW, b"cccc"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        let result = decode_call_result(&fields, None, &inputs).unwrap();
        let table = &result.tables[0];
        assert_eq!(table.name, "RFCTABLE");
        assert_eq!(table.rows().unwrap(), &[b"aaaa".to_vec(), b"bbbb".to_vec(), b"cccc".to_vec()]);
    }

    /// The other observed shape: the block replaces the table wholesale, and
    /// its rows arrive through the ordinary header-plus-content tags.
    #[test]
    fn replace_delta_discards_the_rows_the_call_sent() {
        let inputs = [sent("FIELDS", &[b"aaaa"])];
        let mut header8 = Vec::new();
        header8.extend_from_slice(&4u32.to_be_bytes());
        header8.extend_from_slice(&2u32.to_be_bytes());
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_REPLACE, &header(0x0a, 1, 2)),
            field(Tag::TABLE_HEADER, &header8),
            field(Tag::TABLE_CONTENT, b"xxxx"),
            field(Tag::TABLE_CONTENT, b"yyyy"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        let result = decode_call_result(&fields, None, &inputs).unwrap();
        let table = &result.tables[0];
        assert_eq!(table.name, "FIELDS");
        assert_eq!(table.rows().unwrap(), &[b"xxxx".to_vec(), b"yyyy".to_vec()]);
    }

    /// A third operation replaces the sent rows while still carrying its rows
    /// as `TableDeltaRow`. `/BODS/RFC_READ_TABLE` answers this way for FIELDS.
    #[test]
    fn a_replace_op_in_an_append_shaped_block_discards_the_sent_rows() {
        let inputs = [sent("FIELDS", &[b"aaaa"])];
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_ROW_OP, &header(7, 1, 1)),
            field(Tag::TABLE_DELTA_ROW, b"xxxx"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        let result = decode_call_result(&fields, None, &inputs).unwrap();
        assert_eq!(result.tables[0].rows().unwrap(), &[b"xxxx".to_vec()]);
        assert_eq!(result.tables[0].row_len, 4);
    }

    /// An operation we have no capture for is refused. Picking either
    /// behaviour would hand back a table that looks right and is not.
    /// Each of these was accepted before, and each produced a table that was
    /// plausible and wrong rather than an error.
    #[test]
    fn a_malformed_delta_stream_is_refused() {
        let inputs = [sent("RFCTABLE", &[b"aaaa"])];
        // A row with no operation in front of it.
        let orphan = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_ROW, b"bbbb"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];
        assert!(decode_call_result(&orphan, None, &inputs).is_err());

        // Two operations, one row: the first edit would be lost silently.
        let starved = [
            field(Tag::TABLE_DELTA_ROW_OP, &header(7, 1, 1)),
            field(Tag::TABLE_DELTA_ROW_OP, &header(7, 1, 1)),
            field(Tag::TABLE_DELTA_ROW, b"zzzz"),
        ];
        assert!(decode_call_result(&starved, None, &inputs).is_err());

        // A delete on the tag that carries a row, and an insert on the tag
        // that does not: both used to apply with an empty row.
        let wrong_tag = [field(Tag::TABLE_DELTA_ROW_OP, &header(5, 1, 1))];
        assert!(decode_call_result(&wrong_tag, None, &inputs).is_err());
        let wrong_tag2 = [field(Tag::TABLE_DELTA_DELETE, &header(6, 1, 1))];
        assert!(decode_call_result(&wrong_tag2, None, &inputs).is_err());
    }

    #[test]
    fn an_unknown_operation_is_refused() {
        let inputs = [sent("RFCTABLE", &[b"aaaa"])];
        let fields = [
            field(Tag::TABLE_DELTA_ROW_OP, &header(99, 1, 1)),
            field(Tag::TABLE_DELTA_ROW, b"xxxx"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        assert!(decode_call_result(&fields, None, &inputs).is_err());
    }

    /// A row count that does not add up means the block was understood
    /// wrongly. Reporting the rows anyway would hand back a table that is
    /// silently short, which is the failure mode this whole path exists to
    /// avoid.
    #[test]
    fn a_total_that_does_not_add_up_is_an_error() {
        let inputs = [sent("RFCTABLE", &[b"aaaa", b"bbbb"])];
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_ROW_OP, &header(4, 1, 9)),
            field(Tag::TABLE_DELTA_ROW, b"cccc"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        assert!(decode_call_result(&fields, None, &inputs).is_err());
    }

    /// Named tables still decode as before, including inside a delta section:
    /// a reply carries both when the call sent some tables but not others.
    #[test]
    fn a_named_table_inside_a_section_is_unaffected() {
        let inputs = [sent("RFCTABLE", &[b"aaaa"])];
        let mut header8 = Vec::new();
        header8.extend_from_slice(&4u32.to_be_bytes());
        header8.extend_from_slice(&1u32.to_be_bytes());
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_NAME, &erpl_proto_wire::types::utf16le("DATA")),
            field(Tag::TABLE_HEADER, &header8),
            field(Tag::TABLE_CONTENT, b"zzzz"),
            field(Tag::TABLE_DELTA_ROW_OP, &header(4, 1, 2)),
            field(Tag::TABLE_DELTA_ROW, b"cccc"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        let result = decode_call_result(&fields, None, &inputs).unwrap();
        let names: Vec<&str> = result.tables.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, ["DATA", "RFCTABLE"]);
        assert_eq!(result.tables[1].rows().unwrap().len(), 2);
    }
}

/// Phase 0/1 of `docs/plan-metadata-cache.md`: a shared `MetaCache` handle
/// makes `describe()` share a function interface across `Connection`s.
#[cfg(test)]
mod meta_cache_tests {
    use super::*;
    use crate::meta_cache::MetaCache;
    use crate::transport::RecordingTransport;
    use std::sync::{Arc, Mutex};

    /// A well-formed, empty RFC_PRO reply: no fields at all, just the end
    /// marker. `function_meta_from_result` treats a missing `PARAMS` table as
    /// zero parameters, so this is a valid (if uninteresting)
    /// `RFC_GET_FUNCTION_INTERFACE` reply -- the minimal script
    /// `RecordingTransport` needs to serve a `describe()` round trip.
    fn empty_reply() -> Vec<u8> {
        ProWriter::continuation().finish().expect("encode")
    }

    fn connection(sent: Arc<Mutex<Vec<Vec<u8>>>>, meta: MetaCache) -> Connection {
        Connection::with_transport(
            Box::new(RecordingTransport::new(vec![empty_reply()], sent)),
            [0; 16],
            meta,
        )
    }

    #[test]
    fn two_connections_sharing_a_cache_issue_one_describe() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let shared = MetaCache::new();
        let mut a = connection(sent.clone(), shared.clone());
        let mut b = connection(sent.clone(), shared.clone());

        a.describe("STFC_CONNECTION").expect("first describe");
        // The second connection's cache already has the entry, so its script
        // (one queued reply) is never touched -- proof the second describe
        // never hit the wire, not just that it returned successfully.
        b.describe("STFC_CONNECTION").expect("cache hit, not a wire call");

        assert_eq!(sent.lock().unwrap().len(), 1, "only one RFC_GET_FUNCTION_INTERFACE should be sent");
    }

    #[test]
    fn connections_with_default_caches_do_not_share() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut a = connection(sent.clone(), MetaCache::new());
        let mut b = connection(sent.clone(), MetaCache::new());

        a.describe("STFC_CONNECTION").expect("first describe");
        b.describe("STFC_CONNECTION").expect("second describe");

        assert_eq!(sent.lock().unwrap().len(), 2, "unshared caches must not affect each other");
    }

    #[test]
    fn concurrent_describe_of_the_same_key_does_not_deadlock() {
        let shared = MetaCache::new();
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let mut conn = connection(Arc::new(Mutex::new(Vec::new())), shared.clone());
                std::thread::spawn(move || conn.describe("STFC_CONNECTION").expect("describe"))
            })
            .collect();

        let metas: Vec<_> = handles.into_iter().map(|h| h.join().expect("thread panicked")).collect();
        for m in &metas {
            assert_eq!(m.name, "STFC_CONNECTION");
            assert_eq!(m.parameters.len(), 0);
        }
    }
}

/// Phase 2 of `docs/plan-metadata-cache.md`: a stale cache entry self-heals
/// rather than corrupting a decode.
#[cfg(test)]
mod self_heal_tests {
    use super::*;
    use crate::error::is_metadata_mismatch;
    use crate::meta::{Direction, FunctionMeta, ParameterMeta};
    use crate::meta_cache::MetaCache;
    use crate::transport::RecordingTransport;
    use erpl_proto_wire::arfc::{TableInput, TableRows};
    use std::sync::{Arc, Mutex};

    fn field(tag: Tag, value: &[u8]) -> Field<'static> {
        Field {
            tag,
            value: Box::leak(value.to_vec().into_boxed_slice()),
        }
    }

    fn header(op: u32, index: u32, total: u32) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&op.to_be_bytes());
        v.extend_from_slice(&index.to_be_bytes());
        v.extend_from_slice(&total.to_be_bytes());
        v
    }

    fn empty_reply() -> Vec<u8> {
        ProWriter::continuation().finish().expect("encode")
    }

    /// A `FunctionMeta` distinguishable from a freshly-described one: it
    /// carries one parameter, where a fresh describe against `empty_reply`
    /// carries zero -- so a test can tell "still the stale entry" from
    /// "evicted and replaced" without comparing `Arc` pointers.
    fn stale_meta(name: &str) -> Arc<FunctionMeta> {
        Arc::new(FunctionMeta {
            basxml: false,
            name: name.to_string(),
            parameters: vec![ParameterMeta {
                name: "MARKER".into(),
                direction: Direction::Export,
                ty: RfcType::Char,
                length_bytes: 2,
                ref_type: String::new(),
                ref_field: String::new(),
            }],
        })
    }

    fn connection(replies: Vec<Vec<u8>>, sent: Arc<Mutex<Vec<Vec<u8>>>>) -> Connection {
        Connection::with_transport(
            Box::new(RecordingTransport::new(replies, sent)),
            [0; 16],
            MetaCache::new(),
        )
    }

    #[test]
    fn is_metadata_mismatch_excludes_abap_exceptions() {
        let exception = Error::AbapException {
            key: "SOME_EXCEPTION".into(),
            message: "boom".into(),
            detail: Default::default(),
            dump: false,
        };
        assert!(!is_metadata_mismatch(&exception));
        assert!(!is_metadata_mismatch(&Error::UnexpectedRecord {
            during: "test",
            got: "n/a".into(),
        }));
    }

    #[test]
    fn is_metadata_mismatch_includes_table_shaped_desyncs() {
        assert!(is_metadata_mismatch(&Error::TableDelta {
            name: "T".into(),
            declared_rows: 2,
            got_rows: 1,
        }));
        assert!(is_metadata_mismatch(&Error::UndecodableTable {
            name: "T".into(),
            stream_bytes: 3,
            row_len: 4,
            declared_rows: 1,
        }));
    }

    /// An ABAP exception reply must not evict the cache or trigger a
    /// re-describe: `decode_call_result` reports it before it ever types a
    /// value, so it can only be a genuine business failure.
    #[test]
    fn an_abap_exception_does_not_evict_or_redescribe() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        // No replies queued: if this wrongly tried to re-describe, the
        // `RecordingTransport` would return `Error::ConnectionClosed`
        // instead of an `AbapException`, and the test would fail loudly
        // rather than silently passing.
        let mut conn = connection(Vec::new(), sent.clone());
        let stale = stale_meta("FOO");
        conn.meta.put_function("FOO".into(), stale.clone());

        let fields = [field(Tag::ABAP_EXCEPTION_KEY, b"SOME_EXCEPTION")];
        let err = conn
            .decode_with_self_heal(&fields, Some(&stale), &[])
            .expect_err("an ABAP exception must not decode as success");
        assert!(matches!(err, Error::AbapException { .. }));

        assert!(sent.lock().unwrap().is_empty(), "no re-describe should have been sent");
        let cached = conn.meta.get_function("FOO").expect("entry must survive");
        assert!(Arc::ptr_eq(&cached, &stale), "the stale entry must not be evicted");
    }

    /// A table-shaped mismatch evicts the stale entry and re-describes, but
    /// this particular mismatch is request-side (the `sent_tables` the test
    /// hands to `decode_with_self_heal` do not match what the fields
    /// describe, regardless of which `FunctionMeta` is used) -- so the
    /// re-decode fails again after healing, and the error surfaces with the
    /// freshly-fetched metadata already cached for the next call. Exactly
    /// one wire request goes out: the re-describe. The original business
    /// call is never re-issued.
    #[test]
    fn a_table_mismatch_evicts_and_redescribes_then_surfaces_if_redecode_still_fails() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(vec![empty_reply()], sent.clone());
        let stale = stale_meta("FOO");
        conn.meta.put_function("FOO".into(), stale.clone());

        let inputs = [TableInput {
            name: "RFCTABLE".into(),
            rows: TableRows::Raw(vec![b"aaaa".to_vec(), b"bbbb".to_vec()]),
            row_bytes: 4,
        }];
        // Declares a total of 9 rows for a block that supplies one -- the
        // "total that does not add up" shape from `delta_tests`, standing in
        // for a stale interface's row width disagreeing with the reply.
        let fields = [
            field(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes()),
            field(Tag::TABLE_DELTA_ROW_OP, &header(4, 1, 9)),
            field(Tag::TABLE_DELTA_ROW, b"cccc"),
            field(Tag::TABLE_SECTION_END, &1u32.to_be_bytes()),
        ];

        let err = conn
            .decode_with_self_heal(&fields, Some(&stale), &inputs)
            .expect_err("the mismatch is request-side and survives the re-decode");
        assert!(matches!(err, Error::TableDelta { .. }));

        assert_eq!(sent.lock().unwrap().len(), 1, "exactly one re-describe, no re-issued business call");
        let cached = conn.meta.get_function("FOO").expect("fresh entry stays cached");
        assert!(!Arc::ptr_eq(&cached, &stale), "the stale entry must have been evicted");
        assert_eq!(cached.parameters.len(), 0, "the cached entry is now the freshly-described one");
    }

    /// Not a self-heal test: `describe` has no staleness detection of its
    /// own (no TTL, no fingerprint -- explicitly out of scope, see the
    /// plan's "Non-goals"). This only pins down that an *explicitly*
    /// invalidated entry behaves like any other cache miss -- a plain
    /// re-fetch -- which is what every self-heal eviction above relies on.
    #[test]
    fn describe_re_fetches_after_explicit_invalidation() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(vec![empty_reply()], sent.clone());
        conn.meta.put_function("FOO".into(), stale_meta("FOO"));

        conn.meta.invalidate_function("foo");
        let fresh = conn.describe("FOO").expect("re-fetch after invalidate");

        assert_eq!(sent.lock().unwrap().len(), 1);
        assert_eq!(fresh.parameters.len(), 0);
    }

    /// The same table mismatch as above, but driven through the real
    /// `invoke_with_table_inputs` -> `exchange_call_with_tables` path over
    /// `RecordingTransport`, instead of calling `decode_with_self_heal`
    /// directly. This is the end-to-end proof that self-heal's "no
    /// double-execution" guarantee holds along the path an application
    /// actually calls: exactly two requests go out -- the business call,
    /// then the re-describe -- never the business call twice.
    #[test]
    fn self_heal_over_the_wire_sends_the_business_call_exactly_once() {
        let mismatched_reply = {
            let mut writer = ProWriter::continuation();
            writer
                .push(Tag::TABLE_SECTION_BEGIN, &1u32.to_be_bytes())
                .push(Tag::TABLE_DELTA_ROW_OP, &header(4, 1, 9))
                .push(Tag::TABLE_DELTA_ROW, b"cccc")
                .push(Tag::TABLE_SECTION_END, &1u32.to_be_bytes());
            writer.finish().expect("encode")
        };
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(vec![mismatched_reply, empty_reply()], sent.clone());
        let stale = stale_meta("FOO");
        conn.meta.put_function("FOO".into(), stale);

        let inputs = [TableInput {
            name: "RFCTABLE".into(),
            rows: TableRows::Raw(vec![b"aaaa".to_vec(), b"bbbb".to_vec()]),
            row_bytes: 4,
        }];
        let err = conn
            .invoke_with_table_inputs("FOO", &[] as &[(&str, RfcValue)], &inputs)
            .expect_err("the mismatch is request-side and survives the re-decode");
        assert!(matches!(err, Error::TableDelta { .. }));

        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "the business call, then exactly one re-describe -- never the business call twice");
        assert!(conn.self_heal_exhausted, "self-heal must have run and confirmed staleness");
    }

    #[test]
    fn retry_on_stale_metadata_is_off_by_default_and_toggles() {
        let mut conn = connection(Vec::new(), Arc::new(Mutex::new(Vec::new())));
        assert!(!conn.retry_on_stale_metadata);
        conn.set_retry_on_stale_metadata(true);
        assert!(conn.retry_on_stale_metadata);
    }

    /// The bug a review caught: gating `invoke`'s opt-in retry on
    /// "the final error merely has a metadata-mismatch shape" would re-issue
    /// the business call on a bare wire desync, which happens *before*
    /// `decode_with_self_heal` ever runs and so confirms nothing about
    /// staleness. The gate must be `self_heal_exhausted`, which only a
    /// self-heal attempt that actually ran and still failed can set.
    #[test]
    fn retry_does_not_fire_on_a_wire_desync_that_never_reached_self_heal() {
        let mut conn = connection(Vec::new(), Arc::new(Mutex::new(Vec::new())));
        conn.set_retry_on_stale_metadata(true);
        assert!(!conn.self_heal_exhausted, "nothing has run self-heal yet");

        let desync = Error::WireDesync {
            source: erpl_proto_wire::cpic::ProError::BadHeader,
            window: "n/a".into(),
        };
        assert!(is_metadata_mismatch(&desync), "shape alone still matches");
        // The actual gate `invoke` uses is `self_heal_exhausted`, not the
        // error shape -- which is exactly what stays false here, since
        // nothing called `decode_with_self_heal`.
        assert!(!(conn.retry_on_stale_metadata && conn.self_heal_exhausted));
    }
}

#[cfg(test)]
mod throughput_tests {
    use super::*;
    use crate::meta_cache::MetaCache;
    use crate::throughput::Throughput;
    use crate::transport::RecordingTransport;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    fn empty_reply() -> Vec<u8> {
        ProWriter::continuation().finish().expect("encode")
    }

    /// A connection whose script answers `replies` describes and nothing else.
    fn connection(sent: Arc<Mutex<Vec<Vec<u8>>>>, replies: usize) -> Connection {
        Connection::with_transport(
            Box::new(RecordingTransport::new(
                std::iter::repeat_with(empty_reply).take(replies).collect(),
                sent,
            )),
            [0; 16],
            MetaCache::new(),
        )
    }

    #[test]
    fn one_wire_exchange_is_one_call_and_a_cache_hit_is_none() {
        // The definition worth pinning: a call is a round trip, not an API
        // invocation. The reference counts metadata lookups for exactly this
        // reason, and a cached lookup issues nothing so counts nothing.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 1);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));

        conn.describe("STFC_CONNECTION").expect("first describe");
        assert_eq!(counters.stats().calls, 1, "the wire round trip counts");

        conn.describe("STFC_CONNECTION").expect("second describe");
        assert_eq!(counters.stats().calls, 1, "a cache hit is not a call");
    }

    #[test]
    fn byte_counts_are_the_payloads_that_actually_moved() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent.clone(), 1);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));
        conn.describe("STFC_CONNECTION").expect("describe");

        let written: usize = sent.lock().expect("lock").iter().map(|r| r.len()).sum();
        let stats = counters.stats();
        assert_eq!(stats.sent_bytes, written as u64, "sent bytes are what was written");
        assert_eq!(
            stats.received_bytes,
            empty_reply().len() as u64,
            "received bytes are what came back"
        );
    }

    #[test]
    fn one_set_of_counters_sums_several_connections() {
        // The shape the reference documents and the reason this takes an `Arc`.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let counters = Throughput::new();
        let mut a = connection(sent.clone(), 1);
        let mut b = connection(sent, 1);
        a.set_throughput(Some(counters.clone()));
        b.set_throughput(Some(counters.clone()));

        a.describe("STFC_CONNECTION").expect("a");
        b.describe("STFC_STRUCTURE").expect("b");
        assert_eq!(counters.stats().calls, 2);
    }

    #[test]
    fn reset_zeroes_the_counters_but_stays_attached() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 2);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));

        conn.describe("STFC_CONNECTION").expect("first");
        counters.reset();
        assert_eq!(counters.stats().calls, 0);
        assert_eq!(counters.stats().sent_bytes, 0);

        // Reset is not detach: the next call is still counted.
        conn.describe("STFC_STRUCTURE").expect("second");
        assert_eq!(counters.stats().calls, 1);
        assert!(conn.throughput().is_some());
    }

    #[test]
    fn detaching_stops_the_counting() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 2);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));
        conn.describe("STFC_CONNECTION").expect("counted");

        conn.set_throughput(None);
        conn.describe("STFC_STRUCTURE").expect("not counted");
        assert_eq!(counters.stats().calls, 1);
        assert!(conn.throughput().is_none());
    }

    #[test]
    fn a_reply_is_dumped_exactly_once() {
        // `ERPL_DUMP_FIELDS` is how every table-delta rule in this file was
        // read off the wire, so losing it is a real loss -- and it was lost
        // once already, silently, when the printing moved out of
        // `decode_call_result` to keep stderr out of the timing span.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 1);
        let before = DUMP_CALLS.with(|c| c.get());
        conn.describe("STFC_CONNECTION").expect("describe");
        assert_eq!(
            DUMP_CALLS.with(|c| c.get()) - before,
            1,
            "one reply should be dumped once -- not zero times, not twice"
        );
    }

    #[test]
    fn an_unattached_connection_never_reads_the_clock() {
        // The claim that justifies instrumenting the call path at all. Asserted
        // by counting timestamps rather than by timing anything, because a
        // wall-clock comparison would be flaky and this is exact.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 1);

        let before = crate::throughput::clock_reads();
        conn.describe("STFC_CONNECTION").expect("describe");
        let unattached = crate::throughput::clock_reads() - before;
        assert_eq!(unattached, 0, "an unmonitored call took {unattached} timestamps");

        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 1);
        conn.set_throughput(Some(Throughput::new()));
        let before = crate::throughput::clock_reads();
        conn.describe("STFC_CONNECTION").expect("describe");
        let attached = crate::throughput::clock_reads() - before;
        assert!(attached > 0, "a monitored call must actually measure something");
    }

    #[test]
    fn the_parts_never_exceed_the_whole() {
        // Guards against double counting when an exchange nests inside
        // another's decode: the inner one is its own call, but its time is
        // already inside the outer total.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 1);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));
        conn.describe("STFC_CONNECTION").expect("describe");

        let s = counters.stats();
        let parts = s.network_write + s.reply_wait + s.deserialization;
        assert!(
            parts <= s.total,
            "parts {parts:?} exceed total {:?}",
            s.total
        );
    }

    /// A transport whose writes always fail, for the one property that needs
    /// a send to go wrong.
    struct RefusesToWrite;

    impl crate::transport::Transport for RefusesToWrite {
        fn send_record_counted(&mut self, _data: &[u8], _sent: &mut usize) -> Result<()> {
            // Nothing reaches the wire, so `sent` is left at zero.
            Err(Error::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
        }
        fn recv_record(&mut self, _during: &'static str) -> Result<(crate::transport::RecordKind, Vec<u8>)> {
            unreachable!("nothing is ever sent, so nothing is received")
        }
        fn set_io_timeout(&self, _t: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
        fn conversation_id_display(&self) -> String {
            String::new()
        }
    }

    /// A transport that accepts `ok_records` records and then fails, to model
    /// a fragmented send breaking partway.
    struct FailsAfter {
        remaining: usize,
    }

    impl crate::transport::Transport for FailsAfter {
        fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
            if self.remaining == 0 {
                return Err(Error::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)));
            }
            self.remaining -= 1;
            *sent += data.len();
            Err(Error::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)))
        }
        fn recv_record(&mut self, _during: &'static str) -> Result<(crate::transport::RecordKind, Vec<u8>)> {
            unreachable!("the send always fails")
        }
        fn set_io_timeout(&self, _t: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
        fn conversation_id_display(&self) -> String {
            String::new()
        }
    }

    #[test]
    fn bytes_that_reached_the_wire_before_a_failure_are_counted() {
        // The case that made recording-on-success wrong: a payload sent in
        // APPC fragments can have several accepted before a later one breaks,
        // and those bytes really did travel. The transport reports its own
        // progress, so the count follows the wire rather than the outcome.
        let mut conn =
            Connection::with_transport(Box::new(FailsAfter { remaining: 1 }), [0; 16], MetaCache::new());
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));

        assert!(conn.describe("STFC_CONNECTION").is_err(), "the send fails");
        assert!(
            counters.stats().sent_bytes > 0,
            "bytes accepted before the failure must still count"
        );
    }

    #[test]
    fn a_send_that_never_happened_counts_no_bytes() {
        // Recording the length before the write would report traffic that
        // never left the process -- a broken pipe still has a payload in hand.
        let mut conn = Connection::with_transport(Box::new(RefusesToWrite), [0; 16], MetaCache::new());
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));

        assert!(conn.describe("STFC_CONNECTION").is_err(), "the write fails");
        let stats = counters.stats();
        assert_eq!(stats.sent_bytes, 0, "nothing reached the socket");
        // The attempt is still a call: it was made, and it failed.
        assert_eq!(stats.calls, 1);
    }

    #[test]
    fn a_failed_call_still_counts_and_leaves_the_depth_clean() {
        // A script that runs dry: the exchange fails after the depth was
        // entered. If the guard did not restore it, every later call would
        // look nested and stop recording a total.
        let sent = Arc::new(Mutex::new(Vec::new()));
        let mut conn = connection(sent, 0);
        let counters = Throughput::new();
        conn.set_throughput(Some(counters.clone()));

        assert!(conn.describe("STFC_CONNECTION").is_err(), "the script is empty");
        assert_eq!(counters.stats().calls, 1, "a failed call is still a call");
        assert_eq!(conn.exchange_depth.load(Ordering::Relaxed), 0, "depth restored");
    }
}

/// This machine's addresses as text, IPv4 then IPv6.
///
/// Best effort: a UDP socket is "connected" to a routable address, which sends
/// nothing but makes the kernel choose the outbound interface, so the answer
/// is the address this host would actually use. When that fails the loopback
/// is reported rather than nothing, since the field is informational.
fn local_addresses() -> (String, String) {
    let v4 = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("203.0.113.1:9")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "127.0.0.1".to_string());
    let v6 = std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| {
            s.connect("[2001:db8::1]:9")?;
            s.local_addr()
        })
        .map(|a| a.ip().to_string())
        .unwrap_or_else(|_| "::1".to_string());
    (v4, v6)
}

/// This machine's host name, or an empty string when it cannot be read.
pub(crate) fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())
        // Windows sets neither; its own name for the machine is this.
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| h.trim().to_string())
        .unwrap_or_default()
}

/// The operating-system user, which the reference announces in the APPC
/// Initialize data (spec APPC-7). Informational only -- the gateway records it
/// -- so an unset variable leaves the field blank rather than failing.
pub(crate) fn os_user() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_default()
}

#[cfg(test)]
mod image_tests {
    //! A reply table is one image, allocated once by the inflater; rows are
    //! views into it (issue #61, spec TBL-12).

    use super::*;
    use crate::meta_cache::MetaCache;
    use erpl_proto_wire::compress;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    struct Counting;
    // Per thread: the lib tests run in parallel and must not count each
    // other's allocations.
    thread_local! {
        static ALLOCS: Cell<usize> = const { Cell::new(0) };
        static BYTES: Cell<usize> = const { Cell::new(0) };
        // Bytes currently allocated by this thread, and the high-water mark
        // since the last `reset_peak` -- what decides a reply's footprint is
        // how many full-size buffers are alive *at once*, not how many were
        // ever requested.
        static LIVE: Cell<isize> = const { Cell::new(0) };
        static PEAK: Cell<isize> = const { Cell::new(0) };
    }
    fn bump(bytes: usize) {
        let _ = ALLOCS.try_with(|a| a.set(a.get() + 1));
        let _ = BYTES.try_with(|b| b.set(b.get() + bytes));
    }
    fn live_delta(delta: isize) {
        let _ = LIVE.try_with(|l| {
            let now = l.get() + delta;
            l.set(now);
            let _ = PEAK.try_with(|p| {
                if now > p.get() {
                    p.set(now)
                }
            });
        });
    }
    fn live() -> isize {
        LIVE.with(|l| l.get())
    }
    /// Starts a new high-water mark at the current live total.
    fn reset_peak() {
        let now = live();
        PEAK.with(|p| p.set(now));
    }
    fn peak() -> isize {
        PEAK.with(|p| p.get())
    }
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            bump(layout.size());
            let p = System.alloc(layout);
            if !p.is_null() {
                live_delta(layout.size() as isize);
            }
            p
        }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            live_delta(-(layout.size() as isize));
            System.dealloc(ptr, layout)
        }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            bump(new_size);
            let p = System.realloc(ptr, layout, new_size);
            if !p.is_null() {
                // Counted as a new block and then the old one freed: a realloc
                // that moves holds both for the copy, so the peak is an upper
                // bound rather than an understatement.
                live_delta(new_size as isize);
                live_delta(-(layout.size() as isize));
            }
            p
        }
    }
    #[global_allocator]
    static GLOBAL: Counting = Counting;

    fn counted<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
        let a0 = ALLOCS.with(|a| a.get());
        let b0 = BYTES.with(|b| b.get());
        let out = f();
        (out, ALLOCS.with(|a| a.get()) - a0, BYTES.with(|b| b.get()) - b0)
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn header(row_len: u32, rows: u32) -> Vec<u8> {
        let mut v = row_len.to_be_bytes().to_vec();
        v.extend_from_slice(&rows.to_be_bytes());
        v
    }

    /// A compressed table stream as the server sends it (spec CMP-1): the
    /// 8-byte RFC prefix, SAP's 8-byte header, then LZH.
    fn compressed_stream(plain: &[u8]) -> Vec<u8> {
        let payload = compress::lzh_compress(plain);
        let mut stream = vec![0x7b, 0x02, 0x00, 0xea];
        stream.extend_from_slice(&((payload.len() + 8) as u32).to_be_bytes());
        stream.extend_from_slice(&(plain.len() as u32).to_le_bytes());
        stream.push(0x12);
        stream.extend_from_slice(&[0x1f, 0x9d, 0x00]);
        stream.extend_from_slice(&payload);
        stream
    }

    /// `RFC_READ_TABLE`'s `DATA` for `rows` rows of `TAB512`, chunked as the
    /// wire carries it (spec TBL-3).
    fn read_table_fields(rows: usize) -> (Vec<Vec<u8>>, Vec<Field<'static>>) {
        let mut plain = Vec::with_capacity(rows * 1024);
        for i in 0..rows {
            plain.extend_from_slice(&utf16(&format!("{:<512}", format!("PROG{i:06}"))));
        }
        let stream = compressed_stream(&plain);
        let mut owned: Vec<Vec<u8>> = vec![utf16("DATA"), header(1024, rows as u32)];
        owned.extend(stream.chunks(8000).map(|c| c.to_vec()));
        let fields: Vec<Field<'static>> = owned
            .iter()
            .enumerate()
            .map(|(i, v)| Field {
                tag: match i {
                    0 => Tag::TABLE_NAME,
                    1 => Tag::TABLE_HEADER,
                    _ => Tag::TABLE_COMPRESSED_CHUNK,
                },
                value: Box::leak(v.clone().into_boxed_slice()),
            })
            .collect();
        (owned, fields)
    }

    /// Replays a reply as the transport would deliver it: one owned `Vec` per
    /// APPC data record, as `recv_appc_record` hands them out. Each record is
    /// cut from the whole message *when it is received*, so its allocation
    /// falls inside the measurement exactly as the real transport's does.
    struct Scripted {
        message: Vec<u8>,
        at: usize,
    }

    impl crate::transport::Transport for Scripted {
        fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
            *sent += data.len();
            Ok(())
        }
        fn recv_record(&mut self, _during: &'static str) -> Result<(crate::transport::RecordKind, Vec<u8>)> {
            assert!(self.at < self.message.len(), "the script ran out of records");
            let end = (self.at + erpl_proto_wire::appc::MAX_FRAGMENT_BYTES).min(self.message.len());
            let record = self.message[self.at..end].to_vec();
            self.at = end;
            Ok((crate::transport::RecordKind::Data, record))
        }
        fn set_io_timeout(&self, _t: std::time::Duration) -> std::io::Result<()> {
            Ok(())
        }
        fn conversation_id_display(&self) -> String {
            String::new()
        }
    }

    /// One `RFC_READ_TABLE` reply the size erpl asks for (32,768 rows of
    /// `TAB512`, compressed and chunked), split into APPC-sized records.
    /// The text is short and the rest padding, as in `DD04T`, so the stream
    /// compresses about as well as the live one does.
    fn read_table_reply(rows: usize) -> (Vec<u8>, usize) {
        let mut plain = Vec::with_capacity(rows * 1024);
        for i in 0..rows {
            let text = format!("ZROLL{i:07}|E|{:<30}|Data element {i} description", "X");
            plain.extend_from_slice(&utf16(&format!("{text:<512}")));
        }
        let stream = compressed_stream(&plain);
        let mut w = ProWriter::continuation();
        w.push(Tag::TABLE_NAME, &utf16("DATA"));
        w.push(Tag::TABLE_HEADER, &header(1024, rows as u32));
        for chunk in stream.chunks(8000) {
            w.push(Tag::TABLE_COMPRESSED_CHUNK, chunk);
        }
        let mut message = w.finish().expect("message");
        erpl_proto_wire::cpic::append_trailer(&mut message);
        (message, stream.len())
    }

    /// Where a large reply's memory goes, stage by stage (the page-fault
    /// follow-up to #102). Prints the table BENCHMARKS.md cites.
    #[test]
    fn a_large_reply_stage_footprint() {
        const ROWS: usize = 32_768;
        let image = ROWS * 1024;
        let (script, compressed) = read_table_reply(ROWS);
        let wire = script.len();
        let mut conn = Connection::with_transport(
            Box::new(Scripted { message: script, at: 0 }),
            [0; 16],
            MetaCache::new(),
        );

        let base = live();
        reset_peak();
        let (message, a1, b1) = counted(|| conn.recv_pro_message().expect("reassembled"));
        let after_recv = (live() - base, peak() - base);

        reset_peak();
        let (fields, a2, b2) = counted(|| {
            ProReader::new(&message).and_then(|r| r.collect_fields()).expect("fields")
        });
        let after_fields = (live() - base, peak() - base);

        reset_peak();
        let (result, a3, b3) = counted(|| decode_call_result(&fields, None, &[]).expect("decode"));
        let after_decode = (live() - base, peak() - base);
        drop(fields);
        drop(message);
        let after_drop = live() - base;

        let rows = result.table("DATA").expect("DATA").rows().expect("rows");
        assert_eq!(rows.len(), ROWS);

        let mb = |b: isize| b as f64 / 1_048_576.0;
        eprintln!("reply: {ROWS} rows, image {:.1} MB, compressed stream {:.2} MB, wire {:.2} MB", mb(image as isize), mb(compressed as isize), mb(wire as isize));
        eprintln!("stage            allocs   requested MB   live after MB   peak MB");
        eprintln!("reassembly     {a1:8} {:14.2} {:15.2} {:9.2}", mb(b1 as isize), mb(after_recv.0), mb(after_recv.1));
        eprintln!("field parse    {a2:8} {:14.2} {:15.2} {:9.2}", mb(b2 as isize), mb(after_fields.0), mb(after_fields.1));
        eprintln!("table decode   {a3:8} {:14.2} {:15.2} {:9.2}", mb(b3 as isize), mb(after_decode.0), mb(after_decode.1));
        eprintln!("message freed  {:>8} {:>14} {:15.2}", "", "", mb(after_drop));

        // The budget that keeps it so. Reassembly holds the message once
        // (each record is freed once appended); decoding holds the image
        // plus two compressed-size buffers -- the message the fields borrow
        // from and the joined stream -- and no second image-sized copy.
        let slack = 1 << 20;
        assert!(
            after_recv.1 <= 2 * wire as isize + slack,
            "reassembly peaked at {:.2} MB for a {:.2} MB reply",
            mb(after_recv.1),
            mb(wire as isize)
        );
        assert!(
            after_decode.1 <= (image + 3 * compressed) as isize + slack,
            "decoding peaked at {:.2} MB for a {:.2} MB image: a second full-size copy",
            mb(after_decode.1),
            mb(image as isize)
        );
    }

    /// Decoding 32,768 rows costs a handful of allocations and holds no more
    /// than the image plus one transient copy of it.
    #[test]
    fn a_large_table_reply_is_one_image_not_one_vec_per_row() {
        const ROWS: usize = 32_768;
        let (_owned, fields) = read_table_fields(ROWS);
        let (result, allocs, bytes) = counted(|| decode_call_result(&fields, None, &[]));
        let result = result.expect("decode");
        let table = result.table("DATA").expect("DATA");
        let rows = table.rows().expect("rows");
        assert_eq!(rows.len(), ROWS);
        assert_eq!(&rows[ROWS - 1][..16], &utf16("PROG032767")[..16]);
        let image = ROWS * 1024;
        assert!(
            allocs < 64,
            "decoding {ROWS} rows made {allocs} allocations; rows must be views into one image"
        );
        assert!(
            bytes < image * 5 / 2,
            "decoding requested {bytes} bytes for a {image}-byte image"
        );
    }

    /// Spec TBL-1: the server sends a row's fields without the trailing
    /// alignment padding the header declares. Every row is padded to the
    /// stride on receipt, or the second row reads from the wrong offset.
    #[test]
    fn short_rows_are_padded_to_the_declared_stride() {
        let owned = vec![
            utf16("PARAMS"),
            header(404, 2),
            vec![b'a'; 402],
            vec![b'b'; 402],
        ];
        let fields: Vec<Field<'static>> = owned
            .iter()
            .enumerate()
            .map(|(i, v)| Field {
                tag: match i {
                    0 => Tag::TABLE_NAME,
                    1 => Tag::TABLE_HEADER,
                    _ => Tag::TABLE_CONTENT,
                },
                value: Box::leak(v.clone().into_boxed_slice()),
            })
            .collect();
        let result = decode_call_result(&fields, None, &[]).expect("decode");
        let table = result.table("PARAMS").expect("PARAMS");
        let rows = table.rows().expect("rows");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].len(), 404, "row 0 is padded to the stride");
        assert_eq!(&rows[0][..402], &[b'a'; 402][..]);
        assert_eq!(&rows[0][402..], &[0, 0]);
        assert_eq!(&rows[1][..402], &[b'b'; 402][..], "row 1 starts at the stride");
    }

    /// A header may declare any width; padding every row to it must not
    /// become a server-driven allocation. Beyond the layouts' cap the table
    /// is undecodable and nothing is allocated for its rows.
    #[test]
    fn an_absurd_declared_row_width_is_refused_before_it_is_allocated() {
        let owned = vec![utf16("T"), header(u32::MAX, 1), vec![1u8, 2]];
        let fields: Vec<Field<'static>> = owned
            .iter()
            .enumerate()
            .map(|(i, v)| Field {
                tag: match i {
                    0 => Tag::TABLE_NAME,
                    1 => Tag::TABLE_HEADER,
                    _ => Tag::TABLE_CONTENT,
                },
                value: Box::leak(v.clone().into_boxed_slice()),
            })
            .collect();
        let (result, _, bytes) = counted(|| decode_call_result(&fields, None, &[]));
        let result = result.expect("decode");
        assert!(result.table("T").expect("T").rows().is_err(), "a 4 GiB row width");
        assert!(bytes < 1 << 20, "decoding requested {bytes} bytes for a refused table");
    }

    /// A chunked stream shorter than the declared rows need is a truncated
    /// delivery, reported rather than returned as a smaller table.
    #[test]
    fn a_stream_shorter_than_the_declared_rows_is_refused() {
        let plain = utf16(&format!("{:<512}", "ONLY")); // one row of TAB512
        let stream = compressed_stream(&plain);
        let owned = vec![utf16("DATA"), header(1024, 3), stream];
        let fields: Vec<Field<'static>> = owned
            .iter()
            .enumerate()
            .map(|(i, v)| Field {
                tag: match i {
                    0 => Tag::TABLE_NAME,
                    1 => Tag::TABLE_HEADER,
                    _ => Tag::TABLE_COMPRESSED_CHUNK,
                },
                value: Box::leak(v.clone().into_boxed_slice()),
            })
            .collect();
        let result = decode_call_result(&fields, None, &[]).expect("decode");
        assert!(
            result.table("DATA").expect("DATA").rows().is_err(),
            "one row delivered where three were declared"
        );
    }

    /// A row longer than the stride is a disagreement between the header and
    /// the content, and is refused rather than cut to fit.
    #[test]
    fn a_row_longer_than_the_stride_is_refused() {
        let owned = vec![utf16("T"), header(4, 1), vec![1u8; 6]];
        let fields: Vec<Field<'static>> = owned
            .iter()
            .enumerate()
            .map(|(i, v)| Field {
                tag: match i {
                    0 => Tag::TABLE_NAME,
                    1 => Tag::TABLE_HEADER,
                    _ => Tag::TABLE_CONTENT,
                },
                value: Box::leak(v.clone().into_boxed_slice()),
            })
            .collect();
        let result = decode_call_result(&fields, None, &[]).expect("decode");
        let table = result.table("T").expect("T");
        assert!(table.rows().is_err(), "a 6-byte row in a 4-byte stride");
    }
}

#[cfg(test)]
mod t100_tests {
    //! Which T100 identities are real messages (CLAUDE.md, "The ABAP error
    //! taxonomy"): measured against SAP's PyRFC over `RFC_RAISE_ERROR`.
    use super::*;

    fn field(tag: Tag, value: &str) -> Field<'static> {
        Field {
            tag,
            value: Box::leak(value.as_bytes().to_vec().into_boxed_slice()),
        }
    }

    fn failure(ty: &str, runtime_id: &str, text: &str) -> Error {
        let fields = [
            field(Tag::ABAP_RUNTIME_ID, runtime_id),
            field(Tag::ABAP_ERROR_MESSAGE, text),
            field(Tag::ABAP_MESSAGE_CLASS, "SR"),
            field(Tag::ABAP_MESSAGE_TYPE, ty),
            field(Tag::ABAP_MESSAGE_NUMBER, "006"),
        ];
        decode_call_result(&fields, None, &[]).unwrap_err()
    }

    /// `RFC_RAISE_ERROR MESSAGETYPE=0` arrives as SR/006 with type `0`, which
    /// is no ABAP message type. SAP's library reports it as a short dump --
    /// code 3, key `MESSAGE_TYPE_UNKNOWN`, no T100 identity -- so a message
    /// whose type ABAP does not have is not a message.
    #[test]
    fn a_message_of_a_type_abap_does_not_have_is_no_message() {
        for ty in ["0", "1", "2", "3", "B"] {
            match failure(ty, "MESSAGE_TYPE_UNKNOWN", &format!("Message type {ty} is unknown.")) {
                Error::AbapException { key, detail, dump, .. } => {
                    assert_eq!(key, "MESSAGE_TYPE_UNKNOWN", "type {ty}");
                    assert!(dump, "type {ty}");
                    assert_eq!(detail, crate::error::AbapMessage::default(), "type {ty}");
                }
                other => panic!("type {ty}: {other:?}"),
            }
        }
    }

    /// The six types ABAP has keep their identity.
    #[test]
    fn a_message_of_a_real_type_keeps_its_identity() {
        for ty in ["A", "E", "I", "S", "W", "X"] {
            match failure(ty, "", "Function not supported") {
                Error::AbapException { detail, .. } => {
                    assert_eq!((detail.class.as_str(), detail.ty.as_str()), ("SR", ty));
                }
                other => panic!("type {ty}: {other:?}"),
            }
        }
    }
}

#[cfg(all(test, feature = "snc"))]
mod snc_sso_tests {
    use super::*;
    fn params() -> ConnectionParams {
        ConnectionParams {
            user: "DEVELOPER".into(), password: "must-not-be-sent".into(), snc_sso: true,
            snc: Some(erpl_proto_snc::SncConfig { library: "unused".into(),
                my_name: String::new(), partner_name: "p:CN=server".into(),
                qop: erpl_proto_snc::Qop::Privacy }), ..Default::default()
        }
    }
    #[test]
    fn authenticated_identity_comes_from_server() {
        let mut system=SystemInfo::default();
        absorb_system_info(&mut system,&[Field {tag:Tag::SESSION_USER,value:&utf16le("MAPPED_USER  ")}]);
        assert_eq!(system.user,"MAPPED_USER");
    }
    #[test]
    fn sso_omits_password_even_when_supplied() {
        let record = build_logon_message(&params(), &[0;16]).unwrap();
        let fields = ProReader::new(&record).unwrap().collect_fields().unwrap();
        assert!(!fields.iter().any(|f| f.tag == Tag::PASSWORD));
        assert!(fields.iter().any(|f| f.tag == Tag::USER && f.value == b"DEVELOPER"));
    }
    #[test]
    fn sso_without_snc_refuses_to_build_a_logon() {
        let mut p=params(); p.snc=None;
        assert!(build_logon_message(&p, &[0;16]).is_err());
    }
    #[test]
    fn encrypted_password_mode_keeps_password_field() {
        let mut p=params(); p.snc_sso=false;
        let record=build_logon_message(&p,&[0;16]).unwrap();
        let fields=ProReader::new(&record).unwrap().collect_fields().unwrap();
        assert!(fields.iter().any(|f| f.tag == Tag::PASSWORD));
    }
}

#[cfg(test)]
mod metadata_key_tests {
    //! Which connections share a dictionary (issue #75).
    use super::*;

    fn direct(host: &str, sysnr: &str) -> ConnectionParams {
        ConnectionParams { host: host.into(), sysnr: sysnr.into(), ..Default::default() }
    }

    #[test]
    fn host_and_instance_identify_the_dictionary() {
        assert_ne!(direct("a", "00").metadata_key(), direct("b", "00").metadata_key());
        assert_ne!(direct("a", "00").metadata_key(), direct("a", "01").metadata_key());
    }

    #[test]
    fn client_user_and_language_do_not() {
        // The ABAP dictionary is client-independent: logging on as someone
        // else, or in another client, describes the same interfaces.
        let mut other = direct("a", "00");
        other.client = "800".into();
        other.user = "SOMEONE".into();
        other.lang = "DE".into();
        assert_eq!(direct("a", "00").metadata_key(), other.metadata_key());
    }

    #[test]
    fn an_explicit_port_or_a_websocket_host_is_part_of_it() {
        let mut port = direct("a", "00");
        port.port = Some(3301);
        assert_ne!(direct("a", "00").metadata_key(), port.metadata_key());
        let mut ws = direct("a", "00");
        ws.wshost = Some("other".into());
        assert_ne!(direct("a", "00").metadata_key(), ws.metadata_key());
    }
}

#[cfg(test)]
mod callback_tests {
    //! `CALL FUNCTION ... DESTINATION 'BACK'` (spec 21-callback), replayed from
    //! three records of SAP's own conversation (`nwrfc-callback-1`): the
    //! callback the server sent, the answer SAP's library gave, and the reply
    //! that followed. Those records carry no logon, so unlike the capture they
    //! are committed.
    use super::*;
    use crate::meta::{Direction, FunctionMeta, ParameterMeta};
    use crate::server::ServerFailure;
    use crate::transport::RecordingTransport;
    use std::sync::{Arc, Mutex};

    const CALLBACK: &[u8] = include_bytes!("../tests/fixtures/callback/server_callback.bin");
    const SDK_ANSWER: &[u8] = include_bytes!("../tests/fixtures/callback/sdk_answer.bin");
    const REPLY: &[u8] = include_bytes!("../tests/fixtures/callback/server_reply.bin");

    fn param(name: &str, direction: Direction, ty: RfcType, length_bytes: u32) -> ParameterMeta {
        ParameterMeta {
            name: name.into(),
            direction,
            ty,
            length_bytes,
            ref_type: String::new(),
            ref_field: String::new(),
        }
    }

    /// `STFC_CONNECTION`: three `SY-LISEL` fields, 255 characters each.
    fn stfc_connection() -> FunctionMeta {
        FunctionMeta {
            name: "STFC_CONNECTION".into(),
            parameters: vec![
                param("REQUTEXT", Direction::Import, RfcType::Char, 510),
                param("ECHOTEXT", Direction::Export, RfcType::Char, 510),
                param("RESPTEXT", Direction::Export, RfcType::Char, 510),
            ],
            basxml: false,
        }
    }

    fn stfc_connection_back() -> FunctionMeta {
        FunctionMeta {
            name: "STFC_CONNECTION_BACK".into(),
            parameters: vec![
                param("REQUTEXT", Direction::Import, RfcType::Char, 510),
                param("NRBACK", Direction::Import, RfcType::Numc, 10),
                param("ECHOTEXT", Direction::Export, RfcType::Char, 510),
                param("RESPTEXT", Direction::Export, RfcType::Char, 510),
                param("NOBACK", Direction::Export, RfcType::Numc, 10),
            ],
            basxml: false,
        }
    }

    fn connection(replies: Vec<Vec<u8>>) -> (Connection, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let conn = Connection::with_transport(
            Box::new(RecordingTransport::new(replies, sent.clone())),
            [0; 16],
            crate::meta_cache::MetaCache::new(),
        );
        (conn, sent)
    }

    fn call_back(conn: &mut Connection) -> Result<CallResult> {
        let meta = stfc_connection_back();
        let encoded = conn
            .encode_call_parameters(&meta, &[("REQUTEXT", RfcValue::Text("hello back".into())), ("NRBACK", RfcValue::Text("1".into()))])
            .unwrap();
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        let payload = build_call_message("STFC_CONNECTION_BACK", &encoded, &outputs).unwrap();
        conn.exchange_call_with_tables(payload, Some(&meta), &[])
    }

    fn text(result: &CallResult, name: &str) -> String {
        match result.values.iter().find(|(n, _)| n == name) {
            Some((_, RfcValue::Text(t))) => t.trim_end().to_string(),
            other => panic!("{name}: {other:?}"),
        }
    }

    /// CB-1, CB-2: the callback is answered as SAP's library answers it --
    /// byte for byte -- and the call then completes with its own reply.
    #[test]
    fn a_callback_is_answered_and_the_call_completes() {
        let (mut conn, sent) = connection(vec![CALLBACK.to_vec(), REPLY.to_vec()]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        conn.install_callback(
            stfc_connection(),
            Box::new(move |request: &CallbackRequest| {
                let requtext = request
                    .imports
                    .iter()
                    .find(|(n, _)| n == "REQUTEXT")
                    .map(|(_, v)| match v {
                        RfcValue::Text(t) => t.trim_end().to_string(),
                        other => format!("{other:?}"),
                    })
                    .unwrap_or_default();
                log.lock().unwrap().push((request.function.clone(), requtext.clone()));
                Ok(vec![
                    ("ECHOTEXT".to_string(), RfcValue::Text(requtext)),
                    ("RESPTEXT".to_string(), RfcValue::Text("answered by the client".into())),
                ]
                .into())
            }),
        )
        .unwrap();

        let result = call_back(&mut conn).expect("the call completes after its callback");

        assert_eq!(*seen.lock().unwrap(), vec![("STFC_CONNECTION".to_string(), "hello back".to_string())]);
        assert_eq!(text(&result, "NOBACK"), "00001", "NOBACK is NUMC 5");
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "the call, then the callback's answer");
        assert_eq!(sent[1], SDK_ANSWER, "the answer differs from SAP's library's");
    }

    /// CB-4: with no handler, SAP's library deallocates the conversation and
    /// fails the call naming nothing on the wire; here the error names the
    /// function, and the connection knows its conversation is gone.
    #[test]
    fn without_a_handler_the_call_fails_and_the_conversation_ends() {
        let (mut conn, sent) = connection(vec![CALLBACK.to_vec(), REPLY.to_vec()]);
        match call_back(&mut conn) {
            Err(Error::CallbackNotInstalled { function }) => assert_eq!(function, "STFC_CONNECTION"),
            other => panic!("expected CallbackNotInstalled, got {other:?}"),
        }
        assert_eq!(sent.lock().unwrap().len(), 1, "nothing may be sent as an answer");
        assert!(
            !conn.conversation_open.load(std::sync::atomic::Ordering::SeqCst),
            "the conversation must be over"
        );
        // Not "lost" in the sense pyrfc acts on: that means the gateway
        // refused the call, so it never ran and may be re-issued. This call
        // *did* run in ABAP; re-issuing it could run it twice.
        assert!(!conn.conversation_lost(), "reported as a call that never ran");
    }

    /// CB-3: a handler that fails answers with the exception key, and the
    /// call then completes with whatever ABAP made of it.
    #[test]
    fn a_failing_handler_answers_with_the_exception_key() {
        let (mut conn, sent) = connection(vec![CALLBACK.to_vec(), REPLY.to_vec()]);
        conn.install_callback(
            stfc_connection(),
            Box::new(|_: &CallbackRequest| Err(ServerFailure::exception("HANDLER_REFUSED"))),
        )
        .unwrap();
        call_back(&mut conn).expect("the scripted reply follows");
        let sent = sent.lock().unwrap();
        let answer = ProReader::new(&sent[1]).unwrap().collect_fields().unwrap();
        let key = answer.iter().find(|f| f.tag == Tag::ABAP_EXCEPTION_KEY).expect("an exception key");
        assert_eq!(decode_text(key.value), "HANDLER_REFUSED");
        assert!(answer.iter().any(|f| f.tag == Tag(0x0667)), "the 0x0667 field that closes a raise");
    }
}

#[cfg(test)]
mod callback_table_tests {
    //! CB-7: a callback that carries a TABLES parameter, replayed from SAP's own
    //! conversation (`oracle/nwrfc_callback_tables.cpp` against
    //! `Z_ERPL_CB_TABLES`, which calls `STFC_STRUCTURE` back with two rows).
    //! `none` leaves the table as it came; `all` changes row 1, appends a row
    //! and deletes the last original row.
    use super::*;
    use crate::meta::{Direction, FunctionMeta, ParameterMeta};
    use crate::transport::RecordingTransport;
    use erpl_proto_wire::arfc::{TableInput, TableRows};
    use std::sync::{Arc, Mutex};

    const CALLBACK_NONE: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_callback_none.bin");
    const ANSWER_NONE: &[u8] = include_bytes!("../tests/fixtures/callback_tables/sdk_answer_none.bin");
    const REPLY_NONE: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_reply_none.bin");
    const CALLBACK_ALL: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_callback_all.bin");
    const ANSWER_ALL: &[u8] = include_bytes!("../tests/fixtures/callback_tables/sdk_answer_all.bin");
    const REPLY_ALL: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_reply_all.bin");
    const CALLBACK_CLEAR: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_callback_clear.bin");
    const ANSWER_CLEAR: &[u8] = include_bytes!("../tests/fixtures/callback_tables/sdk_answer_clear.bin");
    const REPLY_CLEAR: &[u8] = include_bytes!("../tests/fixtures/callback_tables/server_reply_clear.bin");

    /// RFCTEST's Unicode row, as the server declares it in the table header.
    const ROW: usize = 264;

    fn param(name: &str, direction: Direction, ty: RfcType, length_bytes: u32, ref_type: &str) -> ParameterMeta {
        ParameterMeta {
            name: name.into(),
            direction,
            ty,
            length_bytes,
            ref_type: ref_type.into(),
            ref_field: String::new(),
        }
    }

    fn stfc_structure() -> FunctionMeta {
        FunctionMeta {
            name: "STFC_STRUCTURE".into(),
            parameters: vec![
                param("IMPORTSTRUCT", Direction::Import, RfcType::Structure, ROW as u32, "RFCTEST"),
                param("ECHOSTRUCT", Direction::Export, RfcType::Structure, ROW as u32, "RFCTEST"),
                param("RESPTEXT", Direction::Export, RfcType::Char, 510, ""),
                param("RFCTABLE", Direction::Table, RfcType::Structure, ROW as u32, "RFCTEST"),
            ],
            basxml: false,
        }
    }

    fn z_erpl_cb_tables() -> FunctionMeta {
        FunctionMeta {
            name: "Z_ERPL_CB_TABLES".into(),
            parameters: vec![
                param("IV_INT", Direction::Import, RfcType::Int4, 4, ""),
                param("ES_ECHO", Direction::Export, RfcType::Structure, ROW as u32, "RFCTEST"),
                param("EV_MESSAGE", Direction::Export, RfcType::Char, 510, ""),
                param("EV_RESPTEXT", Direction::Export, RfcType::Char, 510, ""),
                param("EV_SUBRC", Direction::Export, RfcType::Int4, 4, ""),
                param("IT_ROWS", Direction::Table, RfcType::Structure, ROW as u32, "RFCTEST"),
            ],
            basxml: false,
        }
    }

    fn connection(replies: Vec<Vec<u8>>) -> (Connection, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let conn = Connection::with_transport(
            Box::new(RecordingTransport::new(replies, sent.clone())),
            [0; 16],
            crate::meta_cache::MetaCache::new(),
        );
        (conn, sent)
    }

    fn call(conn: &mut Connection) -> Result<CallResult> {
        let meta = z_erpl_cb_tables();
        let encoded = conn.encode_call_parameters(&meta, &[("IV_INT", RfcValue::Int(2))]).unwrap();
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        let payload = build_call_message("Z_ERPL_CB_TABLES", &encoded, &outputs).unwrap();
        conn.exchange_call_with_tables(payload, Some(&meta), &[])
    }

    /// RFCTEST with RFCINT4 and RFCCHAR4 set, every other field initial:
    /// the image is the received row with those two fields replaced, so the
    /// rest -- floats, dates, the hex field -- is exactly what ABAP sent.
    fn rfctest(template: &[u8], int4: i32, char4: &str) -> Vec<u8> {
        let mut row = template.to_vec();
        // DDIF_FIELDINFO_GET on a4h: RFCCHAR4 at 14 (C 4), RFCINT4 at 24 (I).
        row[24..28].copy_from_slice(&int4.to_le_bytes());
        let units: Vec<u8> = char4.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        row[14..22].copy_from_slice(&units);
        row
    }

    fn char4(row: &[u8]) -> String {
        let units: Vec<u16> = row[14..22].chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    }

    fn int4(row: &[u8]) -> i32 {
        i32::from_le_bytes(row[24..28].try_into().unwrap())
    }

    /// Answers the way the oracle's handler does, with `edit` applied.
    fn handler(edit: &'static str, seen: Arc<Mutex<Vec<(String, Vec<(i32, String)>)>>>) -> CallbackHandler {
        Box::new(move |request: &CallbackRequest| {
            let imp = match request.imports.iter().find(|(n, _)| n == "IMPORTSTRUCT") {
                Some((_, RfcValue::Bytes(b))) => b.clone(),
                other => panic!("IMPORTSTRUCT: {other:?}"),
            };
            let table = request.tables.iter().find(|t| t.name == "RFCTABLE").expect("RFCTABLE is passed");
            let rows: Vec<Vec<u8>> = table.rows().unwrap().iter().map(|r| r.to_vec()).collect();
            seen.lock().unwrap().push((
                format!("{} {}", int4(&imp), char4(&imp)),
                rows.iter().map(|r| (int4(r), char4(r))).collect(),
            ));
            let mut edited = rows.clone();
            if edit == "clear" {
                edited.clear();
            }
            if edit == "all" {
                edited[0] = rfctest(&rows[0], 1, "MODI");
                edited.push(rfctest(&rows[0], 99, "ADDD"));
                edited.remove(1);
            }
            let mut answer = CallbackAnswer::from(vec![
                ("ECHOSTRUCT".to_string(), RfcValue::Bytes(rfctest(&imp, int4(&imp) + 1, "ECHO"))),
                ("RESPTEXT".to_string(), RfcValue::Text("tables answered by the client".into())),
            ]);
            if edit != "omit" {
                answer.tables.push(TableInput {
                    name: "RFCTABLE".into(),
                    rows: TableRows::Raw(edited),
                    row_bytes: ROW,
                });
            }
            Ok(answer)
        })
    }

    fn answered(edit: &'static str, callback: &[u8], reply: &[u8]) -> (Vec<u8>, Vec<(String, Vec<(i32, String)>)>, CallResult) {
        let (mut conn, sent) = connection(vec![callback.to_vec(), reply.to_vec()]);
        let seen = Arc::new(Mutex::new(Vec::new()));
        conn.install_callback(stfc_structure(), handler(edit, seen.clone())).unwrap();
        let result = call(&mut conn).expect("the call completes after its callback");
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 2, "the call, then the callback's answer");
        let seen = seen.lock().unwrap().clone();
        (sent[1].clone(), seen, result)
    }

    /// CB-7: the handler is given the table ABAP sent, and the answer carries
    /// it back whole -- byte for byte what SAP's library sends.
    #[test]
    fn a_table_is_passed_to_the_handler_and_answered_whole() {
        let (answer, seen, _) = answered("none", CALLBACK_NONE, REPLY_NONE);
        assert_eq!(
            seen,
            vec![("42 IMPS".to_string(), vec![(1, "SENT".to_string()), (2, "SENT".to_string())])]
        );
        assert_eq!(answer, ANSWER_NONE, "the answer differs from SAP's library's");
    }

    /// CB-7: an edited table goes back as the handler left it -- the whole
    /// table, not a delta -- and ABAP sees the edits.
    #[test]
    fn an_edited_table_is_answered_as_the_handler_left_it() {
        let (answer, _, result) = answered("all", CALLBACK_ALL, REPLY_ALL);
        assert_eq!(answer, ANSWER_ALL, "the answer differs from SAP's library's");
        let rows = result.tables.iter().find(|t| t.name == "IT_ROWS").expect("IT_ROWS");
        let rows: Vec<(i32, String)> = rows.rows().unwrap().iter().map(|r| (int4(r), char4(r))).collect();
        assert_eq!(rows, vec![(1, "MODI".to_string()), (99, "ADDD".to_string())]);
    }

    /// CB-7: a table the handler emptied goes back as a header with no rows
    /// -- not left out, which would hand ABAP its own rows back.
    #[test]
    fn an_emptied_table_is_answered_with_no_rows() {
        let (answer, _, result) = answered("clear", CALLBACK_CLEAR, REPLY_CLEAR);
        assert_eq!(answer, ANSWER_CLEAR, "the answer differs from SAP's library's");
        let rows = result.tables.iter().find(|t| t.name == "IT_ROWS").map(|t| t.rows().unwrap().len());
        assert!(matches!(rows, None | Some(0)), "IT_ROWS: {rows:?}");
    }

    /// The async driver answers by the same code: the same callback, over a
    /// socket whose other end replays SAP's records, gets the same answer.
    #[cfg(feature = "async")]
    #[tokio::test]
    async fn the_async_driver_answers_callbacks_identically() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        async fn read_frame(s: &mut tokio::net::TcpStream) -> Vec<u8> {
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut frame).await.unwrap();
            frame
        }
        async fn write_record(s: &mut tokio::net::TcpStream, data: &[u8]) {
            let mut payload = erpl_proto_wire::templates::DATA_HEADER.to_vec();
            payload.extend_from_slice(data);
            s.write_all(&(payload.len() as u32).to_be_bytes()).await.unwrap();
            s.write_all(&payload).await.unwrap();
        }
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let call = read_frame(&mut s).await;
            assert!(call.len() > 80, "the call");
            write_record(&mut s, CALLBACK_ALL).await;
            let answer = read_frame(&mut s).await;
            write_record(&mut s, REPLY_ALL).await;
            answer[80..].to_vec()
        });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = crate::asynch::AsyncConnection::for_test(stream);
        let seen = Arc::new(Mutex::new(Vec::new()));
        conn.install_callback(stfc_structure(), handler("all", seen.clone())).await.unwrap();
        let meta = z_erpl_cb_tables();
        let iv_int = erpl_proto_wire::types::encode_value_scaled(&RfcValue::Int(2), RfcType::Int4, 4, 0).unwrap();
        let result = conn
            .call_for_test("Z_ERPL_CB_TABLES", &[("IV_INT".to_string(), iv_int)], &meta)
            .await
            .expect("the call completes after its callback");
        assert_eq!(server.await.unwrap(), ANSWER_ALL, "the async answer differs from SAP's library's");
        assert!(!conn.poisoned(), "the exchange is over");
        let rows = result.tables.iter().find(|t| t.name == "IT_ROWS").expect("IT_ROWS");
        let rows: Vec<(i32, String)> = rows.rows().unwrap().iter().map(|r| (int4(r), char4(r))).collect();
        assert_eq!(rows, vec![(1, "MODI".to_string()), (99, "ADDD".to_string())]);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    /// CB-4 on the async driver: no handler deallocates and names the function.
    #[cfg(feature = "async")]
    #[tokio::test]
    async fn the_async_driver_without_a_handler_deallocates() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut len = [0u8; 4];
            s.read_exact(&mut len).await.unwrap();
            let mut call = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut call).await.unwrap();
            let mut payload = erpl_proto_wire::templates::DATA_HEADER.to_vec();
            payload.extend_from_slice(CALLBACK_NONE);
            s.write_all(&(payload.len() as u32).to_be_bytes()).await.unwrap();
            s.write_all(&payload).await.unwrap();
            s.read_exact(&mut len).await.unwrap();
            let mut next = vec![0u8; u32::from_be_bytes(len) as usize];
            s.read_exact(&mut next).await.unwrap();
            next
        });
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = crate::asynch::AsyncConnection::for_test(stream);
        let meta = z_erpl_cb_tables();
        let iv_int = erpl_proto_wire::types::encode_value_scaled(&RfcValue::Int(2), RfcType::Int4, 4, 0).unwrap();
        match conn.call_for_test("Z_ERPL_CB_TABLES", &[("IV_INT".to_string(), iv_int)], &meta).await {
            Err(Error::CallbackNotInstalled { function }) => assert_eq!(function, "STFC_STRUCTURE"),
            other => panic!("expected CallbackNotInstalled, got {other:?}"),
        }
        // The Deallocate template, with this conversation's ID (bytes 40..48)
        // stamped in where the capture's was.
        let mut next = server.await.unwrap();
        let mut expected = erpl_proto_wire::templates::DEALLOCATE_HEADER.to_vec();
        next[40..48].fill(0);
        expected[40..48].fill(0);
        assert_eq!(next, expected, "a Deallocate, not an answer");
        assert!(!conn.poisoned());
    }

    /// CB-7: a table the handler does not return goes back unchanged, as
    /// SAP's library sends one its handler never touched.
    #[test]
    fn a_table_the_handler_leaves_out_goes_back_unchanged() {
        let (answer, _, _) = answered("omit", CALLBACK_NONE, REPLY_NONE);
        assert_eq!(answer, ANSWER_NONE);
    }
}

#[cfg(test)]
mod not_requested_tests {
    //! PRO-8a: a parameter the caller does not want is left out of
    //! `RequestedOutput`, on every invoke path. Measured with SAP's library
    //! (`oracle/abi_requested.c`, and SAP's PyRFC under the `LD_PRELOAD`
    //! capture) against `Z_ERPL_REQUESTED`: `not_requested=["EV_TEXT"]` sends
    //! `RequestedOutput` for every other output, and excluding all of them
    //! sends none at all -- which ABAP reads as "nothing requested".
    use super::*;
    use crate::meta::{Direction, FunctionMeta, ParameterMeta};
    use crate::transport::RecordingTransport;
    use erpl_proto_wire::arfc::{TableInput, TableRows};
    use erpl_proto_wire::cpic::{ProReader, Tag};
    use std::sync::{Arc, Mutex};

    const ROW: u32 = 264;
    const OUTPUTS: [&str; 5] = ["EV_TEXT", "EV_NUMC5", "ES_STRUCT", "EV_REQUESTED", "IT_ROWS"];

    fn param(name: &str, direction: Direction, ty: RfcType, length_bytes: u32, ref_type: &str) -> ParameterMeta {
        ParameterMeta {
            name: name.into(),
            direction,
            ty,
            length_bytes,
            ref_type: ref_type.into(),
            ref_field: String::new(),
        }
    }

    /// `Z_ERPL_REQUESTED`'s interface, as a4h describes it. The basXML path
    /// resolves every structure's layout before it builds the call, which
    /// would be a metadata round trip here, so its copy keeps the scalars:
    /// the `RequestedOutput` construction is what is under test.
    fn z_erpl_requested(basxml: bool) -> FunctionMeta {
        let mut parameters = vec![
            param("IV_INT", Direction::Import, RfcType::Int4, 4, ""),
            param("EV_TEXT", Direction::Export, RfcType::Char, 20, ""),
            param("EV_NUMC5", Direction::Export, RfcType::Numc, 10, ""),
            param("ES_STRUCT", Direction::Export, RfcType::Structure, ROW, "RFCTEST"),
            param("EV_REQUESTED", Direction::Export, RfcType::Char, 510, ""),
            param("IT_ROWS", Direction::Table, RfcType::Structure, ROW, "RFCTEST"),
        ];
        if basxml {
            parameters.retain(|p| p.ty != RfcType::Structure);
        }
        FunctionMeta { name: "Z_ERPL_REQUESTED".into(), parameters, basxml }
    }

    /// A connection that knows the interface and records what it sends. It has
    /// no replies, so every call fails after sending -- only the request is
    /// under test.
    fn connection(basxml: bool) -> (Connection, Arc<Mutex<Vec<Vec<u8>>>>) {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let cache = crate::meta_cache::MetaCache::new();
        cache.put_function("Z_ERPL_REQUESTED".into(), Arc::new(z_erpl_requested(basxml)));
        let conn = Connection::with_transport(Box::new(RecordingTransport::new(vec![], sent.clone())), [0; 16], cache);
        (conn, sent)
    }

    /// The `RequestedOutput` names of the one record sent.
    fn requested(sent: &Arc<Mutex<Vec<Vec<u8>>>>) -> Vec<String> {
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "one call record");
        ProReader::new(&sent[0])
            .unwrap()
            .collect_fields()
            .unwrap()
            .iter()
            .filter(|f| f.tag == Tag::REQUESTED_OUTPUT)
            .map(|f| {
                let units: Vec<u16> = f.value.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                String::from_utf16_lossy(&units).trim_end().to_string()
            })
            .collect()
    }

    fn rows() -> Vec<TableInput> {
        vec![TableInput { name: "IT_ROWS".into(), rows: TableRows::Raw(vec![vec![0; ROW as usize]]), row_bytes: ROW as usize }]
    }

    /// Every path, with `exclude` set: what each one put in `RequestedOutput`,
    /// and the outputs its interface declares.
    fn every_path(exclude: &[&str]) -> Vec<(&'static str, Vec<String>, Vec<String>)> {
        let imports = [("IV_INT", RfcValue::Int(42))];
        let mut out = Vec::new();
        let mut run = |label: &'static str, basxml: bool, f: &dyn Fn(&mut Connection)| {
            let (mut conn, sent) = connection(basxml);
            conn.set_not_requested("Z_ERPL_REQUESTED", exclude.iter().map(|s| s.to_string()));
            f(&mut conn);
            let declared = z_erpl_requested(basxml).output_names().iter().map(|s| s.to_string()).collect();
            out.push((label, requested(&sent), declared));
        };
        run("invoke", false, &|c| drop(c.invoke("Z_ERPL_REQUESTED", &imports)));
        run("invoke_with_table_inputs", false, &|c| {
            drop(c.invoke_with_table_inputs("Z_ERPL_REQUESTED", &imports, &rows()))
        });
        run("invoke_with_table_inputs (basXML)", true, &|c| {
            drop(c.invoke_with_table_inputs("Z_ERPL_REQUESTED", &imports, &[]))
        });
        run("invoke_with_tables", false, &|c| {
            drop(c.invoke_with_tables("Z_ERPL_REQUESTED", &imports, &[("IT_ROWS", vec![String::new()])]))
        });
        run("invoke_with_deep", false, &|c| drop(c.invoke_with_deep("Z_ERPL_REQUESTED", &imports, &rows(), &[])));
        run("invoke (basXML)", true, &|c| drop(c.invoke("Z_ERPL_REQUESTED", &imports)));
        out
    }

    fn without(declared: &[String], skip: &[&str]) -> Vec<String> {
        declared.iter().filter(|n| !skip.contains(&n.as_str())).cloned().collect()
    }

    fn all_but(skip: &[&str]) -> Vec<String> {
        OUTPUTS.iter().filter(|n| !skip.contains(n)).map(|s| s.to_string()).collect()
    }

    #[test]
    fn nothing_excluded_requests_every_output() {
        for (path, names, declared) in every_path(&[]) {
            assert_eq!(names, declared, "{path}");
        }
    }

    #[test]
    fn an_excluded_export_is_not_requested() {
        for (path, names, declared) in every_path(&["EV_TEXT"]) {
            assert_eq!(names, without(&declared, &["EV_TEXT"]), "{path}");
        }
    }

    #[test]
    fn an_excluded_table_is_not_requested() {
        for (path, names, declared) in every_path(&["ES_STRUCT", "IT_ROWS", "EV_NUMC5"]) {
            assert_eq!(names, without(&declared, &["ES_STRUCT", "IT_ROWS", "EV_NUMC5"]), "{path}");
        }
    }

    /// No `RequestedOutput` at all, not "everything": ABAP's `IS REQUESTED`
    /// is false for every output (EV_REQUESTED came back empty).
    #[test]
    fn excluding_every_output_requests_none() {
        for (path, names, _) in every_path(&OUTPUTS) {
            assert!(names.is_empty(), "{path}: {names:?}");
        }
    }

    /// SAP's library matches names exactly: `ev_text` and an unknown name
    /// leave the call as it was (`oracle/abi_requested.c`).
    #[test]
    fn names_match_exactly_and_unknown_ones_are_ignored() {
        for (path, names, declared) in every_path(&["ev_text", "NOSUCH"]) {
            assert_eq!(names, declared, "{path}");
        }
    }

    /// The exclusion belongs to the function it was set for. Any other call
    /// made meanwhile -- the metadata lookups the core makes on its own, a
    /// decimal scale's `DDIF_FIELDINFO_GET` among them -- requests everything,
    /// or a caller excluding `DFIES_WA` would cache a wrong scale for good.
    #[test]
    fn another_function_is_unaffected() {
        let (mut conn, sent) = connection(false);
        conn.set_not_requested("SOME_OTHER_FUNCTION", ["EV_TEXT".to_string()]);
        drop(conn.invoke("Z_ERPL_REQUESTED", &[("IV_INT", RfcValue::Int(42))]));
        assert_eq!(requested(&sent), all_but(&[]));
    }

    /// Even when the caller's own function is `DDIF_FIELDINFO_GET`, the core's
    /// lookups through it -- a structure's layout, a decimal's scale -- request
    /// everything: excluding `DFIES_TAB` there must not cache an empty layout.
    #[test]
    fn the_cores_own_lookups_are_unaffected_even_for_the_same_function() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let cache = crate::meta_cache::MetaCache::new();
        cache.put_function(
            "DDIF_FIELDINFO_GET".into(),
            Arc::new(FunctionMeta {
                name: "DDIF_FIELDINFO_GET".into(),
                parameters: vec![
                    param("TABNAME", Direction::Import, RfcType::Char, 60, ""),
                    param("ALL_TYPES", Direction::Import, RfcType::Char, 2, ""),
                    param("DFIES_WA", Direction::Export, RfcType::Structure, ROW, "DFIES"),
                    param("DFIES_TAB", Direction::Table, RfcType::Structure, ROW, "DFIES"),
                ],
                basxml: false,
            }),
        );
        let mut conn = Connection::with_transport(Box::new(RecordingTransport::new(vec![], sent.clone())), [0; 16], cache);
        conn.set_not_requested("DDIF_FIELDINFO_GET", ["DFIES_TAB".to_string(), "DFIES_WA".to_string()]);
        drop(conn.describe_structure("RFCTEST"));
        let names = requested(&sent);
        assert!(names.iter().any(|n| n == "DFIES_TAB"), "{names:?}");
    }

    /// A nested scope restores the outer exclusion when it ends, on a panic
    /// too, and `lookup` does the same.
    #[test]
    fn scopes_restore_what_they_found() {
        let (mut conn, _) = connection(false);
        conn.with_not_requested("OUTER", ["A".to_string()], |c| {
            c.with_not_requested("INNER", ["B".to_string()], |_| ());
            assert_eq!(c.not_requested, Some(("OUTER".into(), vec!["A".into()])));
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                c.with_not_requested("INNER", ["B".to_string()], |_| panic!("inside"))
            }));
            assert!(unwound.is_err());
            assert_eq!(c.not_requested, Some(("OUTER".into(), vec!["A".into()])));
            let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.lookup(|_| panic!("inside"))));
            assert!(unwound.is_err());
            assert_eq!(c.not_requested, Some(("OUTER".into(), vec!["A".into()])));
        });
        assert_eq!(conn.not_requested, None);
    }

    /// The exclusion lasts until cleared, as the bindings scope it per call.
    #[test]
    fn clearing_requests_everything_again() {
        let (mut conn, sent) = connection(false);
        conn.set_not_requested("Z_ERPL_REQUESTED", ["EV_TEXT".to_string()]);
        conn.clear_not_requested();
        drop(conn.invoke("Z_ERPL_REQUESTED", &[("IV_INT", RfcValue::Int(42))]));
        assert_eq!(requested(&sent), all_but(&[]));
    }
}

#[cfg(test)]
mod placeholder_tests {
    use super::*;

    fn utf16(text: &str) -> &'static [u8] {
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        Box::leak(bytes.into_boxed_slice())
    }

    fn field(tag: Tag, text: &str) -> Field<'static> {
        Field { tag, value: utf16(text) }
    }

    /// The reply to `RFC_RAISE_ERROR` METHOD 3 on kernel 816, field for field
    /// (`ERPL_DUMP_FIELDS=1`): a short dump, `COMPUTE_INT_ZERODIVIDE`, carrying
    /// DO/410 typed X with the variable `STRING` -- not the `&STRING&` the
    /// older kernel sent. SAP's library reports it as a runtime failure with
    /// no message (`oracle/abi_after_message.c`: rc=3), so the placeholder
    /// must be dropped whichever form the variable takes.
    #[test]
    fn a_dump_with_the_816_placeholder_has_no_message() {
        let fields = [
            field(Tag::ABAP_MESSAGE_CLASS, "DO"),
            field(Tag::ABAP_MESSAGE_TYPE, "X"),
            field(Tag::ABAP_MESSAGE_NUMBER, "410"),
            field(Tag::ABAP_MESSAGE_V1, "STRING"),
            field(Tag::ABAP_RUNTIME_ID, "COMPUTE_INT_ZERODIVIDE"),
            field(Tag::ABAP_ERROR_MESSAGE, "Division by 0 (type I or INT8)"),
        ];
        match decode_call_result(&fields, None, &[]) {
            Err(Error::AbapException { key, detail, dump, .. }) => {
                assert_eq!(key, "COMPUTE_INT_ZERODIVIDE");
                assert!(dump);
                assert!(detail.class.is_empty(), "placeholder kept: {detail:?}");
            }
            other => panic!("expected an ABAP exception, got {other:?}"),
        }
    }
}
