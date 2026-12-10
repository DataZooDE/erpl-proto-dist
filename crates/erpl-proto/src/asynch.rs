//! Async client.
//!
//! The protocol lives in `erpl-proto-wire` and does no I/O, so this is a driver
//! rather than a second implementation: it sequences the same records as the
//! blocking client and shares every codec, so a codec-level fix lands in both
//! at once. That is the point of the sans-IO split.
//!
//! It is **not** feature-equivalent to the blocking client. Deliberate gaps,
//! each of which fails loudly rather than silently:
//! - **No outbound fragmentation** (spec APPC-6): a payload larger than
//!   [`erpl_proto_wire::appc::MAX_FRAGMENT_BYTES`] is refused with
//!   [`Error::Unsupported`] instead of being dropped by the server. Large
//!   `invoke_with_deep` table inputs need the blocking [`crate::Connection`].
//! - **No SNC**: there is no secure-context handshake here; the driver speaks
//!   plaintext only.
//! - **No pooling**: [`crate::Pool`] holds blocking connections; it cannot hold
//!   an [`AsyncConnection`].
//! - **No `not_requested`** (spec PRO-8a): there is no
//!   [`crate::Connection::with_not_requested`] here, so every output is
//!   requested. Unlike the gaps above this one cannot fail loudly, because
//!   there is no option to refuse.
//!
//! Callbacks (`DESTINATION 'BACK'`, spec 21-callback) are answered as the
//! blocking client answers them, by the same code: the answer is built
//! sans-IO, and only sending it is this driver's.
//!
//! Enabled by the `async` feature.

use crate::client::{CallResult, ConnectionParams, SystemInfo};
use crate::error::{Error, Result};
use erpl_proto_wire::appc::{AppcFunction, AppcRecord, APPC_HEADER_LEN};
use erpl_proto_wire::cpic::ProReader;
use erpl_proto_wire::ni::{encode_frame, NiDecoder};
use erpl_proto_wire::templates;
use erpl_proto_wire::types::{encode_value, utf16le, RfcType, RfcValue};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const CONVERSATION_ID_OFFSET: usize = 40;
const CONVERSATION_ID_LEN: usize = 8;

/// An async RFC connection.
///
/// One connection is a single conversation and cannot interleave calls, so
/// `&mut self` is required throughout — the type system enforces what the
/// protocol requires. Concurrency comes from holding several connections; the
/// async driver has no pool of its own ([`crate::Pool`] holds blocking
/// connections and waits on a `Condvar`, which would stall an executor), so an
/// async caller manages its own set of `AsyncConnection`s.
pub struct AsyncConnection {
    stream: TcpStream,
    decoder: NiDecoder,
    conversation_id: [u8; CONVERSATION_ID_LEN],
    nonce: [u8; 16],
    metadata_cache: HashMap<String, Arc<crate::meta::FunctionMeta>>,
    /// Decimal scales of DDIC elements, as the blocking client caches them.
    element_scales: HashMap<String, u32>,
    /// Set while a request/reply exchange is in flight, cleared only once the
    /// reply has fully arrived (M-4). A future dropped mid-exchange -- e.g.
    /// under `tokio::time::timeout` -- leaves this set, so the next call
    /// refuses rather than decoding the abandoned reply as its own.
    poisoned: bool,
    /// Set once the gateway has said the conversation is gone (spec PRO-12).
    ///
    /// Nothing can be sent on it again. The call that provoked it never
    /// reached ABAP — the gateway refused to route it — so a caller that
    /// reconnects may safely re-issue that one call, which is not true of a
    /// call abandoned at a timeout.
    conversation_lost: bool,
    /// Handlers for calls ABAP makes back during a call (spec 21-callback),
    /// by function name.
    callbacks: HashMap<String, crate::client::InstalledCallback>,
    pub system: SystemInfo,
}

impl AsyncConnection {
    /// Opens a connection and logs on.
    pub async fn open(params: &ConnectionParams) -> Result<Self> {
        crate::transport::check_addressing(params)?;
        let addr = format!("{}:{}", params.host, crate::client::gateway_port(params));

        // The whole handshake is bounded by the connect timeout, so a peer that
        // accepts and then stalls cannot hang the caller. The blocking client
        // gets this from socket timeouts; async needs it stated explicitly.
        let stream = tokio::time::timeout(params.connect_timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("connecting to {addr} timed out"),
                ))
            })??;
        stream.set_nodelay(true)?;

        let mut conn = Self {
            stream,
            decoder: NiDecoder::new(),
            conversation_id: [b' '; CONVERSATION_ID_LEN],
            nonce: crate::client::derive_nonce(params),
            metadata_cache: HashMap::new(),
            element_scales: HashMap::new(),
            poisoned: false,
            conversation_lost: false,
            callbacks: HashMap::new(),
            system: SystemInfo::default(),
        };

        let timeout = params.io_timeout;
        tokio::time::timeout(timeout, conn.handshake_and_logon(params))
            .await
            .map_err(|_| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "logon timed out",
                ))
            })??;
        Ok(conn)
    }

    async fn handshake_and_logon(&mut self, params: &ConnectionParams) -> Result<()> {
        // The same addressing as the blocking driver (spec APPC-7, NI-3).
        let local_ip = match self.stream.local_addr().map(|a| a.ip()) {
            Ok(std::net::IpAddr::V4(v4)) => v4.octets(),
            _ => [127, 0, 0, 1],
        };
        let routing =
            templates::routing_handshake(local_ip, &crate::client::hostname(), &params.program);
        self.send_frame(&routing).await?;
        self.recv_frame("routing handshake").await?;

        let (header, data) =
            templates::initialize(&params.host, &params.sysnr, &crate::client::os_user())
                .map_err(crate::transport::handshake_error)?;
        self.send_record(&header, &data).await?;
        let frame = self.recv_frame("APPC initialize").await?;
        let record = AppcRecord::parse(&frame)?;
        if record.function != AppcFunction::Initialize {
            return Err(Error::UnexpectedRecord {
                during: "APPC initialize",
                got: record.function.to_string(),
            });
        }
        let id = record.conversation_id().ok_or(Error::UnexpectedRecord {
            during: "APPC initialize",
            got: "response without a conversation ID".into(),
        })?;
        self.conversation_id.copy_from_slice(id);

        let (header, data) = templates::set_partner_lu(&params.host)
            .map_err(crate::transport::handshake_error)?;
        self.send_record(&header, &data).await?;
        self.send_record(&templates::ALLOCATE_HEADER, &[]).await?;
        let frame = self.recv_frame("APPC allocate").await?;
        let record = AppcRecord::parse(&frame)?;
        crate::transport::check_allocate_reply(record.function, record.data)?;

        self.logon(params).await
    }

    async fn logon(&mut self, params: &ConnectionParams) -> Result<()> {
        let payload = crate::client::build_logon_message(params, &self.nonce)?;
        self.send_record(&templates::DATA_HEADER, &payload).await?;

        let frame = self.recv_frame("logon").await?;
        let record = AppcRecord::parse(&frame)?;
        crate::client::check_free_record(record.data)?;
        let fields = ProReader::new(record.data)?.collect_fields()?;
        crate::client::absorb_system_info(&mut self.system, &fields);
        crate::client::check_logon(&fields)
    }

    // -- transport ---------------------------------------------------------

    async fn send_frame(&mut self, payload: &[u8]) -> Result<()> {
        let mut framed = Vec::with_capacity(payload.len() + 4);
        encode_frame(payload, &mut framed);
        self.stream.write_all(&framed).await?;
        Ok(())
    }

    async fn send_record(&mut self, header: &[u8; APPC_HEADER_LEN], data: &[u8]) -> Result<()> {
        // Unlike the blocking driver (client.rs `send_record`), this one does
        // not split oversized payloads into APPC-6 fragments. An oversized
        // record is not refused with a message -- the server closes the socket,
        // which reads as a bare network fault. Refuse it loudly here so the
        // real cause is diagnosable rather than an opaque connection drop.
        if data.len() > erpl_proto_wire::appc::MAX_FRAGMENT_BYTES {
            return Err(Error::Unsupported {
                feature: "async fragmentation (spec APPC-6)",
                detail: format!(
                    "a {}-byte payload exceeds the {}-byte record limit; the async \
                     driver cannot fragment it. Use the blocking Connection for \
                     payloads this large.",
                    data.len(),
                    erpl_proto_wire::appc::MAX_FRAGMENT_BYTES
                ),
            });
        }
        let mut frame = Vec::with_capacity(APPC_HEADER_LEN + data.len());
        frame.extend_from_slice(header);
        frame[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN]
            .copy_from_slice(&self.conversation_id);
        frame.extend_from_slice(data);
        self.send_frame(&frame).await
    }

    async fn recv_frame(&mut self, during: &'static str) -> Result<Vec<u8>> {
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                return Ok(frame.to_vec());
            }
            let mut buf = [0u8; 16 * 1024];
            let n = self.stream.read(&mut buf).await?;
            if n == 0 {
                return Err(Error::ConnectionClosed { during });
            }
            self.decoder.push(&buf[..n]);
        }
    }

    // -- calls -------------------------------------------------------------

    /// Fetches a function's interface, using the per-connection cache.
    pub async fn describe(&mut self, function: &str) -> Result<Arc<crate::meta::FunctionMeta>> {
        let key = function.to_ascii_uppercase();
        if let Some(cached) = self.metadata_cache.get(&key) {
            return Ok(cached.clone());
        }
        let funcname = format!("{key:<30}");
        let result = self
            .call_encoded(
                crate::meta::METADATA_FUNCTION,
                &[("FUNCNAME".to_string(), utf16le(&funcname))],
                // The same outputs the blocking path asks for: the basXML flag
                // rides along with the interface (spec BXML-10), and asking
                // for PARAMS alone here would quietly give async calls the
                // classic encoding forever.
                &crate::meta::METADATA_OUTPUTS
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>(),
                None,
                &[],
                &[],
            )
            .await?;
        let meta = Arc::new(crate::meta::function_meta_from_result(&key, &result)?);
        self.metadata_cache.insert(key, meta.clone());
        Ok(meta)
    }

    /// The decimal scale a DDIC element declares (spec VAL-6).
    ///
    /// The async driver resolves this itself rather than sharing the blocking
    /// client's cache: the lookup is a call, and a call on this driver is
    /// awaited. What must not differ is the *rule*, which is why both go
    /// through `encode_value_scaled` and `scale_digits`.
    async fn element_scale(&mut self, element: &str) -> Result<u32> {
        if let Some(cached) = self.element_scales.get(element) {
            return Ok(*cached);
        }
        // An element the dictionary does not know has no scale to report: a
        // legitimate 0, cached as such. Only a transport-level failure -- a
        // connection dropped mid-describe -- propagates, so a degraded lookup
        // fails the call instead of silently scaling a BCD by 0 (L-3).
        let scale = match self.invoke_raw_metadata(element).await {
            Ok(scale) => scale,
            Err(Error::AbapException { .. }) => 0,
            Err(e) => return Err(e),
        };
        self.element_scales.insert(element.to_string(), scale);
        Ok(scale)
    }

    /// The scale lookup's own call, encoded without scaling.
    ///
    /// It must not go through `invoke`: that resolves scales, which would ask
    /// for this call again, for ever. `DDIF_FIELDINFO_GET` takes two character
    /// parameters and no packed decimal, so there is nothing to scale.
    async fn invoke_raw_metadata(&mut self, element: &str) -> Result<u32> {
        let meta = self.describe("DDIF_FIELDINFO_GET").await?;
        let encoded: Vec<(String, Vec<u8>)> = [("TABNAME", element), ("ALL_TYPES", "X")]
            .iter()
            .map(|(name, value)| {
                let (ty, length) = match meta.parameter(name) {
                    Some(p) => (p.ty, p.length_bytes),
                    None => (RfcType::String, 0),
                };
                encode_value(&RfcValue::Text((*value).into()), ty, length)
                    .map(|bytes| (name.to_string(), bytes))
                    .map_err(Error::Value)
            })
            .collect::<Result<_>>()?;
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        let result = self
            .call_encoded("DDIF_FIELDINFO_GET", &encoded, &outputs, Some(&meta), &[], &[])
            .await?;
        Ok(result
            .values
            .iter()
            .find(|(name, _)| name == "DFIES_WA")
            .and_then(|(_, value)| match value {
                RfcValue::Bytes(bytes) => Some(bytes.clone()),
                RfcValue::Undecoded { bytes, .. } => Some(bytes.clone()),
                _ => None,
            })
            .and_then(|row| crate::structure::decode_dfies_scale(&row))
            .unwrap_or(0))
    }

    /// Encodes imports the way the blocking client does, scale included.
    async fn encode_call_parameters(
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
            // Same shape as the blocking client (client.rs
            // `encode_call_parameters`): resolve the scale only for a packed
            // decimal -- here via an awaited lookup -- then let the shared
            // `encode_value_scaled` apply it and ignore it for everything else.
            let decimals = if ty == RfcType::Bcd && !ref_type.is_empty() {
                self.element_scale(&ref_type).await?
            } else {
                0
            };
            let bytes = erpl_proto_wire::types::encode_value_scaled(&value, ty, length, decimals)
                .map_err(Error::Value)?;
            encoded.push((name.to_string(), bytes));
        }
        Ok(encoded)
    }

    /// Places the decimal point in packed-decimal exports, as the blocking
    /// client does after a call (spec VAL-6).
    async fn scale_packed_decimals(
        &mut self,
        meta: &crate::meta::FunctionMeta,
        result: &mut CallResult,
    ) -> Result<()> {
        for index in 0..result.values.len() {
            let (name, ref_type, is_bcd) = {
                let (name, _) = &result.values[index];
                match meta.parameter(name) {
                    Some(p) => (name.clone(), p.ref_type.clone(), p.ty == RfcType::Bcd),
                    None => continue,
                }
            };
            if !is_bcd || ref_type.is_empty() {
                continue;
            }
            let decimals = self.element_scale(&ref_type).await?;
            if decimals == 0 {
                continue;
            }
            if let RfcValue::Text(text) = &result.values[index].1 {
                let scaled = erpl_proto_wire::types::scale_digits(text, decimals);
                result.values[index].1 = RfcValue::Text(scaled.clone());
                if let Some(entry) = result.params.iter_mut().find(|(n, _)| n == &name) {
                    entry.1 = scaled;
                }
            }
        }
        Ok(())
    }

    /// Invokes a function, padding inputs from its interface.
    pub async fn invoke(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
    ) -> Result<CallResult> {
        let meta = self.describe(function).await?;
        let encoded = self.encode_call_parameters(&meta, imports).await?;
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        let mut result = self
            .call_encoded(function, &encoded, &outputs, Some(&meta), &[], &[])
            .await?;
        self.scale_packed_decimals(&meta, &mut result).await?;
        Ok(result)
    }

    /// Invokes a function with input tables and deep values, as the blocking
    /// client does.
    ///
    /// Spec TBL-10: a table the call *sends* comes back as a delta against the
    /// rows that went out, so a driver that cannot send tables cannot decode
    /// the replies to them either — the two are one feature, not two.
    pub async fn invoke_with_deep(
        &mut self,
        function: &str,
        imports: &[(&str, impl Into<RfcValue> + Clone)],
        tables: &[crate::TableInput],
        deep: &[crate::DeepInput],
    ) -> Result<CallResult> {
        let meta = self.describe(function).await?;
        let encoded = self.encode_call_parameters(&meta, imports).await?;
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        let mut result = self
            .call_encoded(function, &encoded, &outputs, Some(&meta), tables, deep)
            .await?;
        self.scale_packed_decimals(&meta, &mut result).await?;
        Ok(result)
    }

    async fn call_encoded(
        &mut self,
        function: &str,
        imports: &[(String, Vec<u8>)],
        exports: &[String],
        meta: Option<&crate::meta::FunctionMeta>,
        tables: &[crate::TableInput],
        deep: &[crate::DeepInput],
    ) -> Result<CallResult> {
        // A connection left mid-exchange by a cancelled future is desynced:
        // its socket still holds the abandoned reply. Refuse it rather than
        // decode that reply as the next call's (M-4).
        if self.poisoned {
            return Err(Error::ConnectionClosed {
                during: "a previous async call was cancelled mid-exchange",
            });
        }
        let payload =
            crate::client::build_call_message_full(function, imports, exports, tables, deep)?;
        // Poisoned from here until the reply is fully read. If this future is
        // dropped at any await below, the flag stays set.
        self.poisoned = true;
        self.send_record(&templates::DATA_HEADER, &payload).await?;

        // Spec CB-1: what arrives may be ABAP calling back rather than the
        // reply. Each callback is answered and the reply awaited again; the
        // connection stays poisoned throughout, since the exchange is not over.
        let buffer = loop {
            let message = self.recv_message().await?;
            let Some(function) = crate::client::callback_function(&message)? else {
                break message;
            };
            let Some(mut installed) = self.callbacks.remove(&function.to_ascii_uppercase()) else {
                // CB-4: SAP's library deallocates rather than answering. The
                // call ran in ABAP, so this is not `conversation_lost` (which
                // says a call never ran and may be re-issued); the next call
                // learns from the gateway that the conversation is over.
                self.send_record(&templates::DEALLOCATE_HEADER, &[]).await?;
                self.poisoned = false;
                return Err(Error::CallbackNotInstalled { function });
            };
            // Put the handler back whatever happens, so one failure does not
            // uninstall it for the rest of the connection.
            let answer = installed.answer(&function, &message);
            self.callbacks.insert(function.to_ascii_uppercase(), installed);
            self.send_record(&templates::DATA_HEADER, &answer?).await?;
        };
        // The reply is complete on the wire; the connection is usable again.
        self.poisoned = false;
        let fields = ProReader::new(&buffer)
            .and_then(|r| r.collect_fields())
            .map_err(|e| crate::client::wire_error(&buffer, e))?;
        // `decode_call_result` used to print this itself, which meant every
        // caller got it for free. It was moved out so that writing to stderr
        // would stop inflating the deserialization timer, and this call is
        // what keeps the async driver dumping as it always did.
        crate::client::dump_fields(&fields);
        // The tables that went out, so a delta reply reconstructs against
        // them (spec TBL-10). Passing none here silently produced tables that
        // were short by however many rows the call had sent.
        crate::client::decode_call_result(&fields, meta, tables)
    }

    /// One whole RFC_PRO message: a reply or a callback, reassembled from as
    /// many Data records as it took.
    async fn recv_message(&mut self) -> Result<Vec<u8>> {
        // Spec APPC-6: a large reply is split across several Data records. The
        // same reassembler the blocking driver uses scans each fragment once,
        // resuming from the last field boundary, so reassembly stays linear.
        use erpl_proto_wire::cpic::Reassembly;
        let mut reasm = erpl_proto_wire::cpic::ProReassembler::new();
        loop {
            let frame = self.recv_frame("function call").await?;
            let record = AppcRecord::parse(&frame)?;
            if !record.function.carries_data() {
                return Err(Error::UnexpectedRecord {
                    during: "function call",
                    got: record.function.to_string(),
                });
            }
            // Spec PRO-12: a gateway diagnostic arrives in an ordinary data
            // record and is not RFC_PRO. Fed to the reader it looks like a
            // field that is not finished, so this loop would wait for a
            // continuation that never comes and the call would die of the I/O
            // timeout saying nothing. Checked here as well as in the blocking
            // driver because each owns its own receive loop -- the shared
            // reassembler is what they have in common, and it is the wrong
            // place: by the time bytes reach it they are already assumed to be
            // RFC_PRO.
            if let Some(err) = erpl_proto_wire::cpic::parse_gateway_error(record.data) {
                // The reply is over, so the poison flag comes off; the
                // conversation is gone, which `conversation_lost` reports.
                self.poisoned = false;
                self.conversation_lost = true;
                return Err(Error::Gateway {
                    message: err.message,
                    location: err.location,
                });
            }
            match reasm.push(record.data) {
                Ok(Reassembly::Complete) => break,
                Ok(Reassembly::NeedMore) => {}
                // The reply is complete on the wire (an empty record means our
                // request was malformed), so the connection is usable again --
                // clear the poison flag before returning.
                Ok(Reassembly::Empty) => {
                    self.poisoned = false;
                    return Err(Error::EmptyReply {
                        during: "function call",
                    });
                }
                Err(e) => return Err(crate::client::wire_error(reasm.buffer(), e)),
            }
        }
        Ok(reasm.into_message())
    }

    /// Answers calls ABAP makes back into this client during one of its calls,
    /// as [`crate::Connection::install_callback`] does, with the same handler
    /// type -- run inline on this task, since it is the caller's own code.
    ///
    /// The scale of any packed-decimal parameter is looked up now: nothing can
    /// be described mid-call.
    pub async fn install_callback(
        &mut self,
        meta: crate::meta::FunctionMeta,
        handler: crate::CallbackHandler,
    ) -> Result<()> {
        let mut scales = HashMap::new();
        for p in &meta.parameters {
            if p.ty == erpl_proto_wire::types::RfcType::Bcd && !p.ref_type.is_empty() {
                let key = p.ref_type.to_ascii_uppercase();
                let scale = self.element_scale(&key).await?;
                scales.insert(key, scale);
            }
        }
        let installed = crate::client::InstalledCallback::new(meta, handler, |element| {
            Ok(scales.get(element).copied().unwrap_or(0))
        })?;
        self.callbacks.insert(installed.function_name().to_ascii_uppercase(), installed);
        Ok(())
    }

    /// Removes the handler for `function`, returning whether there was one.
    pub fn remove_callback(&mut self, function: &str) -> bool {
        self.callbacks.remove(&function.to_ascii_uppercase()).is_some()
    }

    /// A connection over a socket that is already past logon, for tests that
    /// script the server's side.
    #[cfg(test)]
    pub(crate) fn for_test(stream: TcpStream) -> Self {
        Self {
            stream,
            decoder: NiDecoder::new(),
            conversation_id: [b' '; CONVERSATION_ID_LEN],
            nonce: [0; 16],
            metadata_cache: HashMap::new(),
            element_scales: HashMap::new(),
            poisoned: false,
            conversation_lost: false,
            callbacks: HashMap::new(),
            system: SystemInfo::default(),
        }
    }

    /// `call_encoded`, for tests that script the server's side.
    #[cfg(test)]
    pub(crate) async fn call_for_test(
        &mut self,
        function: &str,
        imports: &[(String, Vec<u8>)],
        meta: &crate::meta::FunctionMeta,
    ) -> Result<CallResult> {
        let outputs: Vec<String> = meta.output_names().iter().map(|s| s.to_string()).collect();
        self.call_encoded(function, imports, &outputs, Some(meta), &[], &[]).await
    }

    /// Whether a cancelled exchange has left this connection unusable.
    #[cfg(test)]
    pub(crate) fn poisoned(&self) -> bool {
        self.poisoned
    }

    /// Whether the gateway has told us this conversation no longer exists
    /// (spec PRO-12). Once true, only reopening helps.
    pub fn conversation_lost(&self) -> bool {
        self.conversation_lost
    }

    /// Closes the conversation politely.
    pub async fn close(mut self) -> Result<()> {
        self.send_record(&templates::DEALLOCATE_HEADER, &[]).await
    }
}

