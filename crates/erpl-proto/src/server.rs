//! Registered RFC server: attaching to a gateway and waiting to be called.
//!
//! See `docs/spec/13-server.md`.
//!
//! A registered server is the inverse of a client. Rather than connecting to a
//! system in order to call it, the program attaches to a gateway under a
//! program ID and the system calls *it* — which is how an ABAP destination of
//! type T reaches an external program, and what `erpl-rev` is built on.
//!
//! Registration is implemented and evidenced. Inbound dispatch is not: see
//! [`RegisteredServer::register`].

use crate::error::{Error, Result};
use erpl_proto_wire::appc::{fragments, APPC_HEADER_LEN};
use erpl_proto_wire::ni::{encode_frame, NiDecoder};
use erpl_proto_wire::cpic::{ProReader, ProWriter, Tag};
use erpl_proto_wire::server::{
    build_attach_block, build_registration_record, build_release_record, build_routing_frame,
    declared_payload_len, is_final_fragment, parse_inbound_call, parse_register_reply, InboundCall,
    RegisterOutcome, DEREGISTER_FUNCTION, REGISTER_FUNCTION, REQUEST_CONTINUATION,
};
use erpl_proto_wire::server_templates::{
    CALL_ANNOUNCEMENT, INBOUND_REQUEST, PAYLOAD_LENGTH_OFFSET, SERVER_REPLY_HEADER,
};
use erpl_proto_wire::arfc::TableInput;
use erpl_proto_wire::types::{utf16le, RfcValue};
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// How to attach to a gateway.
#[derive(Debug, Clone)]
pub struct ServerParams {
    /// Gateway host.
    pub gwhost: String,
    /// Gateway service; `sapgwNN` or the port itself.
    pub gwserv: String,
    /// The program ID the ABAP destination names.
    pub program_id: String,
    /// Local host name, as reported to the gateway.
    pub host: String,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
    /// How long to wait for a refusal before concluding the gateway accepted.
    ///
    /// Acceptance is silence: the gateway answers a *rejected* registration
    /// with a `0xd1` record and a successful one with nothing at all, then
    /// holds the connection open until something calls. There is no positive
    /// acknowledgement to wait for, so the only way to distinguish the two is
    /// to give a refusal time to arrive. A local gateway answers in
    /// milliseconds; the default is generous.
    pub registration_timeout: Duration,
}

impl Default for ServerParams {
    fn default() -> Self {
        Self {
            gwhost: "localhost".into(),
            gwserv: "3300".into(),
            program_id: String::new(),
            host: "localhost".into(),
            connect_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(60),
            registration_timeout: Duration::from_secs(2),
        }
    }
}

/// How a server refuses a call.
///
/// ABAP distinguishes the two, and so must a server: a classic exception is
/// caught by name and maps to the `sy-subrc` the caller assigned in its
/// `EXCEPTIONS` list, while a message lands on `system_failure` with text.
/// Raising the wrong one gives the caller a `sy-subrc` it never expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerFailure {
    /// A classic ABAP `EXCEPTION`, named in the function's interface.
    ///
    /// A name the interface does not declare reaches the caller as `OTHERS`.
    Exception(String),
    /// A message, as `MESSAGE ... RAISING` produces.
    Message {
        /// Message class, e.g. `SR`.
        class: String,
        /// Message number within the class.
        number: String,
        /// `E`, `W`, `I`, `A` or `S`.
        kind: String,
        /// Placeholder values, filling `&1` onwards.
        variables: Vec<String>,
    },
}

impl ServerFailure {
    /// A classic exception by name.
    pub fn exception(name: impl Into<String>) -> Self {
        ServerFailure::Exception(name.into())
    }

    /// An error message.
    pub fn message(
        class: impl Into<String>,
        number: impl Into<String>,
        variables: Vec<String>,
    ) -> Self {
        ServerFailure::Message {
            class: class.into(),
            number: number.into(),
            kind: "E".into(),
            variables,
        }
    }
}

/// Encodes an export the way a reply carries it for its declared type.
///
/// Spec SRV-7. A reply is **not** uniformly UTF-16, and this is the exception
/// that costs the most to find: a fixed-width `CHAR`, `NUMC`, `DATE` or `TIME`
/// goes back in UTF-16LE, but a variable-length **`STRING` goes back in single
/// bytes, NUL-terminated** — the same encoding it arrives in, and unlike
/// everything beside it in the same record.
///
/// The symptom of getting it wrong is quiet and misleading. UTF-16 `[` is the
/// byte `0x5b` followed by `0x00`, so ABAP reads the first character and stops
/// at what it takes for the terminator: every STRING export arrives one
/// character long. `EV_ROW_COUNT` of `"2"` still looks perfectly correct, which
/// is what makes it look like a truncation bug somewhere else entirely.
///
/// Types this does not name are returned unchanged — `Int`, `Float`, `Bytes`
/// and the decimal floats already encode correctly for a reply.
pub fn export_value(ty: erpl_proto_wire::types::RfcType, value: RfcValue) -> RfcValue {
    use erpl_proto_wire::types::RfcType;
    match (ty, value) {
        (RfcType::String, RfcValue::Text(text)) => {
            let mut bytes = text.into_bytes();
            // The captured length counts the terminator: 25 bytes for 24
            // characters. Omitting it leaves ABAP reading past the value.
            bytes.push(0);
            RfcValue::Bytes(bytes)
        }
        (_, value) => value,
    }
}

/// A program attached to a gateway under a program ID.
pub struct RegisteredServer {
    stream: TcpStream,
    decoder: NiDecoder,
    program_id: String,
    /// Assigned by the gateway when a call arrives, not at registration.
    conversation: [u8; 8],
    /// A call announcement that arrived before registration finished.
    ///
    /// The gateway can dispatch a *queued* call the instant a program ID is
    /// available, which is sooner than the silence window that decides the
    /// registration was accepted (spec SRV-2, SRV-4). The announcement then
    /// lands where an acceptance was expected, so it is kept here for the
    /// first `accept` rather than dropped -- dropping it loses a real call and
    /// leaves the conversation hanging.
    pending_announcement: Option<Vec<u8>>,
    /// The `io_timeout` the server was registered with: how long an idle
    /// wait lasts before the caller gets control back.
    idle_wait: std::time::Duration,
    /// Set by whoever ends a wait from another thread, alongside shutting the
    /// [`interrupter`](Self::interrupter) down. On Unix the shutdown alone
    /// wakes [`wait_for_call`](Self::wait_for_call); on Windows a shutdown
    /// through a duplicated handle does not, so the wait runs in short slices
    /// and checks this between them.
    wake: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Slice length for [`wait_for_call`](Self::wait_for_call): `Some` on
    /// Windows (see `wake`), `None` elsewhere; tests turn it on everywhere.
    wait_slice: Option<Duration>,
}

/// The least time a call that has begun is given to arrive in full, however
/// short the idle wait: the wait is a polling interval, not a deadline for
/// the call (see [`RegisteredServer::accept_within`]).
pub const CALL_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Offset of the conversation ID within an APPC header (spec APPC-3).
const CONVERSATION_ID_OFFSET: usize = 40;

/// Kernel release announced in a server's reply, as in a client's logon.
const KERNEL: &str = "753";

impl RegisteredServer {
    /// Attaches to the gateway.
    ///
    /// # What this does and does not do
    ///
    /// It performs the registration handshake and reports what the gateway
    /// said. It does **not** yet serve inbound calls: the record format of an
    /// inbound request has never been captured, because A4H refuses the
    /// registration for want of a `reginfo` entry and the conversation
    /// therefore ends here. Guessing at the dispatch format would be exactly
    /// the kind of invention this project's method exists to prevent — so the
    /// capture comes first, and it needs a gateway that will accept us.
    pub fn register(params: &ServerParams) -> Result<Self> {
        if params.program_id.is_empty() {
            return Err(Error::UnexpectedRecord {
                during: "gateway registration",
                got: "an empty program ID".into(),
            });
        }

        let port = gateway_port(&params.gwserv);
        let address = format!("{}:{port}", params.gwhost);
        let target = address
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("cannot resolve {address}"),
                )
            })?;

        let stream = TcpStream::connect_timeout(&target, params.connect_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(params.io_timeout))?;
        stream.set_write_timeout(Some(params.io_timeout))?;

        let local = match stream.local_addr()? {
            std::net::SocketAddr::V4(v4) => v4.ip().octets(),
            // The frame carries four raw octets, so a v6 local address has
            // nothing to put there. The gateway matches on the address it sees
            // rather than on this field, so zeros are safe.
            std::net::SocketAddr::V6(_) => [0, 0, 0, 0],
        };

        let mut server = Self {
            stream,
            decoder: NiDecoder::new(),
            program_id: params.program_id.clone(),
            conversation: [0; 8],
            pending_announcement: None,
            idle_wait: params.io_timeout,
            wake: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            wait_slice: crate::transport::default_abort_slice(),
        };

        server.send(&build_routing_frame(&params.program_id, &params.host, local))?;
        server.recv("registration handshake")?;
        server.send(&build_attach_block(&params.program_id, &params.host))?;

        // The request itself is a bare APPC header with no payload. The very
        // same record re-arms the server after a call (spec SRV-9), so it is
        // built in one place rather than twice.
        server.send(&build_registration_record(REGISTER_FUNCTION))?;

        // Only the refusal window is short. Restoring the full timeout
        // afterwards matters: the listen loop waits for an inbound call, which
        // may be a long time coming.
        server
            .stream
            .set_read_timeout(Some(params.registration_timeout))?;
        let reply = server.recv("gateway registration");
        server.stream.set_read_timeout(Some(params.io_timeout))?;

        let reply = match reply {
            Ok(reply) => reply,
            Err(Error::Io(e)) if is_timeout(&e) => {
                // Silence is the acceptance. See `registration_timeout`.
                return Ok(server);
            }
            Err(e) => return Err(e),
        };

        // A call announcement here means two things at once: the registration
        // was accepted, and the first call is already on its way. Reading it as
        // an answer to the registration instead reports "a 45-byte answer that
        // is neither an acceptance nor a refusal" -- 125 bytes less the APPC
        // header -- which names neither the cause nor the call now stranded.
        //
        // The length check is not a formality: `accept` slices the conversation
        // id out of bytes 40..48, so a short frame whose second byte happened
        // to be the announcement code would panic there rather than be
        // reported.
        if reply.get(1) == Some(&CALL_ANNOUNCEMENT) && reply.len() >= APPC_HEADER_LEN {
            server.pending_announcement = Some(reply);
            return Ok(server);
        }

        let payload = reply.get(APPC_HEADER_LEN..).unwrap_or(&[]);
        match parse_register_reply(payload) {
            RegisterOutcome::Accepted => Ok(server),
            RegisterOutcome::Refused(message) => Err(Error::RegistrationRefused {
                program_id: params.program_id.clone(),
                message,
            }),
            // The length alone says nothing about what the gateway objected
            // to, and this is the one reply we have no capture for -- so the
            // bytes travel with the error rather than being summarised away.
            RegisterOutcome::Unrecognised(payload) => Err(Error::UnexpectedRecord {
                during: "gateway registration",
                got: format!(
                    "a {}-byte answer that is neither an acceptance nor a refusal: {:?} / {}",
                    payload.len(),
                    String::from_utf8_lossy(&payload)
                        .replace(|c: char| c.is_control(), "."),
                    erpl_proto_wire::cpic::hex_window(&payload, 0, payload.len().min(64)),
                ),
            }),
        }
    }

    /// Waits at most `wait` for a call to *begin*, then reads it under
    /// `io_timeout`.
    ///
    /// `Ok(None)` when nothing arrived in time -- the idle case, and the only
    /// one in which nothing has been consumed. A short `wait` is how a caller
    /// polls (a synchronous serve wakes every second to let its runtime run),
    /// and it must not also bound the *rest* of the call: a multi-record
    /// request that paused for longer than the poll used to time out half
    /// read, and the next poll then read its remaining records as a new
    /// announcement -- `UnexpectedRecord`, and ABAP never answered. So the
    /// wait is a peek, which takes nothing off the socket, and the call proper
    /// is read with the ordinary timeout.
    ///
    /// `wait` of `None` waits for as long as it takes; `Some(ZERO)` only looks
    /// (SAP's `RfcListenAndDispatch` with 0 answers `RFC_RETRY` at once, and
    /// with a negative timeout blocks indefinitely -- spec SRV-14).
    pub fn accept_within(&mut self, wait: Option<Duration>, io_timeout: Duration) -> Result<Option<InboundCall>> {
        if !self.wait_for_call(wait)? {
            return Ok(None);
        }
        self.set_io_timeout(io_timeout)?;
        self.accept().map(Some)
    }

    /// The waiting half of [`accept_within`](Self::accept_within): whether a
    /// call has begun within `wait`, taking nothing off the socket.
    ///
    /// Separate so a caller can tell *waiting* from *reading a call*: a close
    /// from another thread may end the first by shutting the socket's read
    /// half, and must never cut into the second.
    ///
    /// A signal arriving during the wait (`Interrupted`) does not end it: with
    /// `None` the wait goes on, and a finite wait continues for the time it
    /// has left (SRV-14).
    pub fn wait_for_call(&mut self, wait: Option<Duration>) -> Result<bool> {
        if self.pending_announcement.is_some() {
            return Ok(true);
        }
        // A signal interrupts the wait (EINTR survives SA_RESTART for a socket
        // with a receive timeout). It is not "nothing arrived": `None` keeps
        // waiting, as SRV-14 says -1 does, and a finite wait carries on for
        // the time it has left. Reporting it as idle made any SIGCHLD or
        // profiler tick end a -1 serve with RFC_RETRY.
        let deadline = wait.map(|w| std::time::Instant::now() + w);
        // On Windows the wait runs in slices so a wake set from another thread
        // is seen (see `wake`); elsewhere one wait for the whole time.
        let slice = self.wait_slice;
        loop {
            if self.wake.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::ConnectionClosed {
                    during: "inbound call announcement",
                });
            }
            let remaining = deadline.map(|d| d.saturating_duration_since(std::time::Instant::now()));
            let this_wait = match (remaining, slice) {
                (Some(r), Some(s)) => Some(r.min(s)),
                (Some(r), None) => Some(r),
                (None, s) => s,
            };
            // A zero read timeout is an error to the OS; one millisecond is
            // "only look".
            self.stream
                .set_read_timeout(this_wait.map(|w| w.max(Duration::from_millis(1))))?;
            let mut first = [0u8; 1];
            match self.stream.peek(&mut first) {
                Ok(0) => {
                    return Err(Error::ConnectionClosed {
                        during: "inbound call announcement",
                    })
                }
                Ok(_) => return Ok(true),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                    if remaining.is_some_and(|r| r.is_zero()) {
                        return Ok(false);
                    }
                    continue;
                }
                Err(e)
                    if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
                {
                    // Only a slice ended: wait on, unless the caller's own
                    // wait is over.
                    if slice.is_some() && !remaining.is_some_and(|r| r <= this_wait.unwrap_or_default()) {
                        continue;
                    }
                    return Ok(false);
                }
                Err(_) if self.wake.load(std::sync::atomic::Ordering::SeqCst) => {
                    return Err(Error::ConnectionClosed {
                        during: "inbound call announcement",
                    })
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Waits for the system to call, and reports what it asked for.
    ///
    /// Spec SRV-5. Three records: the gateway announces a call (`0xcf`), sends
    /// the request (`0x03`), and the server answers with its identity
    /// (`0x08`). The request names the function, the destination it came
    /// through, and who is calling.
    ///
    /// The call is *not* answered here — [`RegisteredServer::respond`] does
    /// that, because the answer carries the export values and only the caller
    /// knows them.
    pub fn accept(&mut self) -> Result<InboundCall> {
        // An announcement that overtook the registration is served first.
        let announcement = match self.pending_announcement.take() {
            Some(early) => early,
            None => self.recv("inbound call announcement")?,
        };
        if announcement.len() < APPC_HEADER_LEN {
            return Err(Error::UnexpectedRecord {
                during: "inbound call announcement",
                got: format!("a {}-byte record", announcement.len()),
            });
        }
        if announcement.get(1) != Some(&CALL_ANNOUNCEMENT) {
            return Err(Error::UnexpectedRecord {
                during: "inbound call announcement",
                got: format!("function {:#04x}", announcement.get(1).copied().unwrap_or(0)),
            });
        }
        // The gateway assigns the conversation here, exactly as it does for an
        // outgoing connection (spec APPC-3) — with the roles reversed.
        self.conversation
            .copy_from_slice(&announcement[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + 8]);

        let request = self.recv("inbound request")?;
        if request.get(1) != Some(&INBOUND_REQUEST) {
            return Err(Error::UnexpectedRecord {
                during: "inbound request",
                got: format!("function {:#04x}", request.get(1).copied().unwrap_or(0)),
            });
        }
        // The request must belong to the conversation the announcement opened.
        // The reply is addressed with the id taken from the announcement, so a
        // mismatch would send the answer to a different conversation -- which
        // the caller sees as a call that never came back.
        //
        // A request larger than one record arrives in several (spec SRV-10),
        // and every one of them is checked the same way -- see
        // `request_fragment`. Checking only the first was the merge's mistake:
        // this comment claimed a continuation from another conversation was
        // not something to concatenate, while the code concatenated it.
        let mut payload = self.request_fragment(&request, "inbound request")?.to_vec();
        let mut frame = request;
        while !is_final_fragment(&frame) {
            frame = self.recv("inbound request continuation")?;
            let function = frame.get(1).copied().unwrap_or(0);
            if function != REQUEST_CONTINUATION {
                return Err(Error::UnexpectedRecord {
                    during: "inbound request continuation",
                    got: format!(
                        "function {function:#04x} where a continuation was due; \
                         {} bytes reassembled so far",
                        payload.len()
                    ),
                });
            }
            let fragment = self.request_fragment(&frame, "inbound request continuation")?;
            payload.extend_from_slice(fragment);
        }

        let fields = ProReader::new(&payload)
            .map_err(Error::Pro)?
            .collect_fields()
            .map_err(Error::Pro)?;
        Ok(parse_inbound_call(&fields))
    }

    /// The payload of one request record, refusing anything malformed.
    ///
    /// Three things have to hold before a fragment may be appended, and each
    /// of them was a way to end up with a plausible wrong call rather than an
    /// error:
    ///
    /// - **It is long enough to be a record.** `is_final_fragment` reports
    ///   `true` for a frame too short to hold the flag, so a two-byte frame
    ///   whose second byte happens to be the continuation code ended
    ///   reassembly as though the request were complete.
    /// - **It belongs to this conversation.** The reply is addressed with the
    ///   id the announcement carried, so a fragment from elsewhere spliced in
    ///   here is answered to the wrong peer.
    /// - **Its declared payload length fits the frame.** `record_payload`
    ///   clamps a length that overruns, on the reasoning that the missing
    ///   final flag will fail the loop instead -- which holds only while the
    ///   malformed frame is *not* the final one. Marked final, it parsed
    ///   short and returned a call with fewer parameters than were sent.
    fn request_fragment<'a>(&self, frame: &'a [u8], during: &'static str) -> Result<&'a [u8]> {
        if frame.len() < APPC_HEADER_LEN {
            return Err(Error::UnexpectedRecord {
                during,
                got: format!("a {}-byte record", frame.len()),
            });
        }
        let conversation = &frame[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + 8];
        if conversation != self.conversation {
            return Err(Error::UnexpectedRecord {
                during,
                got: format!(
                    "conversation {}, but the announcement opened {}",
                    String::from_utf8_lossy(conversation),
                    String::from_utf8_lossy(&self.conversation)
                ),
            });
        }
        // `declared_payload_len`, never the reply's `PAYLOAD_LENGTH_OFFSET`:
        // an inbound record declares its length at 56 and an outgoing one at
        // 48. Reading the wrong one here produced 34048 bytes from an 874-byte
        // frame -- a plausible number, and only the live tests said so.
        let declared = declared_payload_len(frame).ok_or_else(|| Error::UnexpectedRecord {
            during,
            got: format!("a {}-byte record", frame.len()),
        })?;
        let body = &frame[APPC_HEADER_LEN..];
        if declared > body.len() {
            return Err(Error::UnexpectedRecord {
                during,
                got: format!(
                    "a record declaring {declared} payload bytes with {} present",
                    body.len()
                ),
            });
        }
        Ok(&body[..declared])
    }

    /// Answers an inbound call.
    ///
    /// Spec SRV-5. One `0x08` record: the server's identity, then a
    /// `ParameterName`/`ParameterValue` pair per export. A function with no
    /// exports — `RFC_PING` — is answered with the identity alone, which is a
    /// complete answer rather than a truncated one.
    ///
    /// Exports the caller did not ask for are dropped instead of being sent:
    /// the caller ignores them, and sending them wastes a round trip's worth
    /// of bytes on every call.
    pub fn respond(&mut self, call: &InboundCall, exports: &[(&str, RfcValue)]) -> Result<()> {
        self.respond_with_tables(call, exports, &[])
    }

    /// Answers an inbound call, returning table parameters as well.
    ///
    /// Reply tables are encoded exactly as a client's input tables are: the
    /// name in UTF-16, a header of row width and count, then one record per
    /// row. That is *not* how they arrive — a request carries them in the
    /// single-byte layout — so a row cannot be echoed back untouched.
    pub fn respond_with_tables(
        &mut self,
        call: &InboundCall,
        exports: &[(&str, RfcValue)],
        tables: &[TableInput],
    ) -> Result<()> {
        let wanted: Vec<(&str, &RfcValue)> = exports
            .iter()
            .filter(|(name, _)| {
                call.requested_outputs.is_empty()
                    || call.requested_outputs.iter().any(|w| w == name)
            })
            .map(|(name, value)| (*name, value))
            .collect();
        self.send_identity(&wanted, tables)?;

        // Saying the conversation is finished is a separate record. Closing
        // the socket instead earns a SYSTEM_FAILURE on the ABAP side even
        // when the reply itself was byte-for-byte correct.
        self.finish_call()
    }

    /// Answers an inbound request with who we are, and any exports.
    fn send_identity(
        &mut self,
        exports: &[(&str, &RfcValue)],
        tables: &[TableInput],
    ) -> Result<()> {
        let mut writer = ProWriter::continuation();
        // The identity prefix is shared with the failure path (`push_identity`)
        // so the two cannot drift; the 0x0667 trailer below is what a reply
        // carrying exports adds on top of it.
        self.push_identity(&mut writer);

        for (name, value) in exports {
            // Numbers go back as binary, not as text. ABAP reads an INT4
            // export as four little-endian bytes; handed the digits "987654"
            // it reads them as an integer and the calling program short-dumps,
            // which surfaces as an opaque HTTP 500 from the class runner
            // rather than as anything about types.
            let bytes = match value {
                RfcValue::Text(text) => utf16le(text),
                RfcValue::Bytes(bytes) => bytes.clone(),
                // ABAP's `i` is INT4; a wider or narrower field needs
                // `RfcValue::Bytes`, since nothing here knows the declared
                // width. A value that does not fit is refused rather than
                // wrapped -- silently sending 1 for 4294967297 is worse than
                // failing.
                RfcValue::Int(i) => i32::try_from(*i)
                    .map_err(|_| Error::UnexpectedRecord {
                        during: "server reply",
                        got: format!(
                            "export {name} is {i}, which does not fit ABAP's INT4; \
                             pass RfcValue::Bytes for a wider field"
                        ),
                    })?
                    .to_le_bytes()
                    .to_vec(),
                RfcValue::Float(x) => x.to_le_bytes().to_vec(),
                RfcValue::Undecoded { bytes, .. } => bytes.clone(),
            };
            writer
                .push(Tag(0x0201), &utf16le(name))
                .push(Tag(0x0203), &bytes);
        }

        erpl_proto_wire::arfc::write_tables(&mut writer, tables).map_err(Error::Table)?;

        // Closing field, sent after the parameters in every captured reply.
        writer.push(Tag(0x0667), &[0, 0, 0, 0, 0, 0, 0, 0]);

        let payload = writer.finish().map_err(Error::Pro)?;
        self.send_reply_record(&SERVER_REPLY_HEADER, &payload)
    }

    /// The identity fields every reply and every failure begins with.
    ///
    /// The field set is the reference implementation's, in its order. A reply
    /// missing `0x0018`, `0x0013` or the `0x0667` trailer is answered by ABAP
    /// with a SYSTEM_FAILURE and no further explanation.
    fn push_identity(&self, writer: &mut ProWriter) {
        writer
            .push(Tag(0x0101), &[0x03, 0x01, 0x01, 0x05, 0x04, 0x01, 0x00, 0x03])
            .push(Tag(0x0103), &[0x00, 0x00, 0x0e, 0x0b])
            .push(
                Tag(0x0106),
                &[0x04, 0x01, 0x00, 0x03, 0x00, 0x0a, 0x02, 0x00, 0x00, 0x00, 0x23],
            )
            .push(Tag(0x0007), &utf16le("127.0.0.1"))
            .push(Tag(0x0018), &utf16le("::1"))
            .push(Tag(0x0011), &utf16le("E"))
            .push(Tag(0x0012), &utf16le(KERNEL))
            .push(Tag(0x0013), &utf16le("793 127.0.0.1"))
            .push(Tag(0x0130), &utf16le(&self.program_id));
    }

    /// Sends a reply record under the given header.
    /// Sends a reply, splitting it across records when it is too large for one.
    ///
    /// Spec SRV-11. A reply above the 28000-byte record limit goes as several `0x08`
    /// records rather than one, and the split is unusually plain: every
    /// fragment carries the *same header*, differing only in the length at
    /// offset 48, and nothing marks the last one. The end of the reply is the
    /// `0x0b` end record that follows it, and the RFC_PRO field stream being
    /// complete.
    ///
    /// That makes it neither of the two rules already in this codebase. A
    /// client sending a large call writes `0x08` fragments and terminates with
    /// an empty `0x09`; a client *reading* a large reply sees `0xcb` fragments
    /// with the last carrying data as `0x09`. Applying either here produces a
    /// reply ABAP cannot read.
    ///
    /// Sending one oversized record instead is what the failure looked like
    /// before: the gateway does not diagnose it, it drops the connection, and
    /// ABAP reports `CM_PRODUCT_SPECIFIC_ERROR` — a communication fault, with
    /// nothing to say the reply was simply too big.
    fn send_reply_record(&mut self, header: &[u8; APPC_HEADER_LEN], payload: &[u8]) -> Result<()> {
        for fragment in fragments(payload) {
            let mut frame = Vec::with_capacity(APPC_HEADER_LEN + fragment.len());
            frame.extend_from_slice(header);
            frame[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + 8]
                .copy_from_slice(&self.conversation);
            frame[PAYLOAD_LENGTH_OFFSET..PAYLOAD_LENGTH_OFFSET + 4]
                .copy_from_slice(&(fragment.len() as u32).to_be_bytes());
            frame.extend_from_slice(fragment);
            self.send(&frame)?;
        }
        Ok(())
    }

    /// Says the call is finished. Closing the socket is not the same thing.
    /// Ends the call and makes the server available for the next one.
    ///
    /// Spec SRV-9. Three records, and all three are needed:
    ///
    /// | record | addressed to | says |
    /// |---|---|---|
    /// | `0x0b` | the conversation | the call is finished |
    /// | `0x2` … `0xd2` | the conversation | the conversation is released |
    /// | `0xd1` | the registration | the server is free again |
    ///
    /// Stopping after the `0x0b` answers the caller correctly and then hangs:
    /// the gateway holds the registration busy for a conversation nothing ever
    /// released, so the *next* `CALL FUNCTION` is never dispatched and ABAP
    /// reports the destination stuck rather than anything about this server.
    /// That failure is invisible in a one-call test, which is why it survived
    /// until `serves_two_calls_in_sequence` went looking for it.
    ///
    /// The re-arm is the registration record unchanged -- see
    /// [`build_registration_record`].
    fn finish_call(&mut self) -> Result<()> {
        let mut end = erpl_proto_wire::server_templates::SERVER_END_HEADER;
        end[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + 8]
            .copy_from_slice(&self.conversation);
        self.send(&end)?;
        self.send(&build_release_record(&self.conversation))?;
        self.send(&build_registration_record(REGISTER_FUNCTION))
    }

    /// Detaches the program ID from the gateway.
    ///
    /// Spec SRV-9: the registration record with function `0xd0`. A server that
    /// simply closes its socket leaves the gateway to notice, which it does,
    /// but not before a caller can be dispatched to a program that is gone.
    pub fn deregister(&mut self) -> Result<()> {
        self.send(&build_registration_record(DEREGISTER_FUNCTION))
    }

    /// Refuses a call.
    ///
    /// Spec SRV-8. The record is the ordinary reply with the error fields in
    /// place of the exports, and a header that differs at offset 79 — `0x05`
    /// where success has `0x09`.
    pub fn raise(&mut self, call: &InboundCall, failure: &ServerFailure) -> Result<()> {
        let _ = call;
        let mut writer = ProWriter::continuation();
        self.push_identity(&mut writer);

        match failure {
            ServerFailure::Exception(name) => {
                writer.push(Tag::ABAP_EXCEPTION_KEY, &utf16le(name));
            }
            ServerFailure::Message {
                class,
                number,
                kind,
                variables,
            } => {
                use erpl_proto_wire::server_templates::{
                    TAG_MESSAGE_CLASS, TAG_MESSAGE_NUMBER, TAG_MESSAGE_TYPE,
                };
                writer
                    .push(Tag(TAG_MESSAGE_CLASS), &utf16le(class))
                    .push(Tag(TAG_MESSAGE_TYPE), &utf16le(kind))
                    .push(Tag(TAG_MESSAGE_NUMBER), &utf16le(number));
                // Variables fill &1 onwards; the first has its own tag and the
                // rest follow it consecutively.
                for (index, value) in variables.iter().take(4).enumerate() {
                    writer.push(Tag(0x0411 + index as u16), &utf16le(value));
                }
                // The empty message field marks this as a message rather than
                // an exception.
                writer.push(Tag::ABAP_ERROR_MESSAGE, &[]);
            }
        }
        writer.push(Tag(0x0667), &[0, 0, 0, 0, 0, 0, 0, 0]);

        let payload = writer.finish().map_err(Error::Pro)?;
        self.send_reply_record(
            &erpl_proto_wire::server_templates::SERVER_FAILURE_HEADER,
            &payload,
        )?;
        self.finish_call()
    }

    /// A second handle on the socket, for ending a wait from another thread:
    /// shutting down its read half makes a blocked [`accept_within`] return
    /// [`Error::ConnectionClosed`], while the write half stays open so the
    /// holder can still [`deregister`](Self::deregister).
    ///
    /// [`accept_within`]: Self::accept_within
    pub fn interrupter(&self) -> std::io::Result<TcpStream> {
        self.stream.try_clone()
    }

    /// A server over an already-connected stream, with no registration, so a
    /// test can drive [`wait_for_call`](Self::wait_for_call) against a local
    /// peer; `slice` forces the Windows sliced wait on any platform.
    #[cfg(test)]
    pub(crate) fn from_stream_for_test(stream: TcpStream, slice: Option<Duration>) -> Self {
        Self {
            stream,
            decoder: NiDecoder::new(),
            program_id: String::new(),
            conversation: [0; 8],
            pending_announcement: None,
            idle_wait: Duration::from_secs(5),
            wake: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            wait_slice: slice,
        }
    }

    /// The flag that ends a wait on every platform: set it, then shut the
    /// [`interrupter`](Self::interrupter)'s read half down. A wait it ends
    /// returns [`Error::ConnectionClosed`], as the shutdown does on Unix.
    pub fn wake_flag(&self) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        self.wake.clone()
    }

    /// The idle wait this server was registered with.
    pub fn idle_wait(&self) -> std::time::Duration {
        self.idle_wait
    }

    /// The program ID this server is attached under.
    pub fn program_id(&self) -> &str {
        &self.program_id
    }

    /// Narrows or widens the socket's read window.
    ///
    /// A server normally waits as long as it takes for the next call, so this
    /// exists for the opposite need: asking "is anything waiting *right now*"
    /// without committing to the full timeout. Draining a conversation before
    /// handing the program ID on is the case that motivates it — only one
    /// server may hold an ID at a time, so a call left unanswered is a call
    /// the next holder receives.
    pub fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))
    }

    fn send(&mut self, payload: &[u8]) -> Result<()> {
        let mut framed = Vec::with_capacity(payload.len() + 4);
        encode_frame(payload, &mut framed);
        self.stream.write_all(&framed)?;
        Ok(())
    }

    fn recv(&mut self, during: &'static str) -> Result<Vec<u8>> {
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                return Ok(frame.to_vec());
            }
            let mut buf = [0u8; 8192];
            let n = crate::transport::read_retrying(&mut self.stream, &mut buf)?;
            if n == 0 {
                return Err(Error::ConnectionClosed { during });
            }
            self.decoder.push(&buf[..n]);
        }
    }
}

impl Drop for RegisteredServer {
    /// Detaches from the gateway before the socket goes.
    ///
    /// Spec SRV-9: the reference implementation sends `0xd0` from
    /// `RfcCloseConnection`, and doing the same is what makes teardown
    /// deterministic. Closing the socket alone eventually works, but only once
    /// the gateway notices — and in the meantime it still holds a registration
    /// that re-armed itself after its last call (SRV-9) and therefore still
    /// looks available. A call dispatched into that window reaches a dead
    /// socket, and the *next* server to register under the same program ID
    /// sees somebody else's call arrive: in the test suite that showed up as
    /// one test receiving the function another test was waiting for.
    ///
    /// Errors are ignored. There is nothing a failing detach could usefully do
    /// here, and the socket is about to close regardless.
    fn drop(&mut self) {
        let _ = self.deregister();
    }
}

/// Whether a read failed because nothing arrived in time.
///
/// Platforms disagree on which of the two errors a socket read timeout
/// produces, and treating the wrong one as a real failure would report a
/// successful registration as broken.
fn is_timeout(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    )
}

/// Resolves `sapgwNN` or a bare port to a port number.
fn gateway_port(service: &str) -> u16 {
    if let Some(number) = service.strip_prefix("sapgw") {
        return 3300 + number.parse::<u16>().unwrap_or(0);
    }
    service.parse().unwrap_or(3300)
}

/// Crew review of #94, F1 (d): a wait for a call that never comes, ended from
/// another thread, in both wait modes; and the Windows model, where only the
/// flag reaches the wait.
#[cfg(test)]
mod wake_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    fn server(slice: Option<Duration>) -> (RegisteredServer, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (RegisteredServer::from_stream_for_test(client, slice), peer)
    }

    fn wait_on_thread(mut s: RegisteredServer) -> std::sync::mpsc::Receiver<(Result<bool>, Instant)> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = s.wait_for_call(None);
            let _ = tx.send((r, Instant::now()));
        });
        rx
    }

    #[test]
    fn a_wake_ends_an_unbounded_wait_promptly() {
        // The platform's own wait mode, and the sliced one (on Windows the
        // same: an unsliced wait there cannot see the wake, by design).
        let mut modes = vec![crate::transport::default_abort_slice(), Some(crate::transport::ABORT_SLICE)];
        modes.dedup();
        for slice in modes {
            let (s, _peer) = server(slice);
            let flag = s.wake_flag();
            let interrupter = s.interrupter().unwrap();
            let rx = wait_on_thread(s);
            std::thread::sleep(Duration::from_millis(200));
            let woken_at = Instant::now();
            flag.store(true, Ordering::SeqCst);
            interrupter.shutdown(std::net::Shutdown::Read).unwrap();
            let (r, done) = rx.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_| panic!("{slice:?}: the wake did not end the wait"));
            assert!(matches!(r, Err(Error::ConnectionClosed { .. })), "{slice:?}: {r:?}");
            assert!(done - woken_at < Duration::from_secs(1), "{slice:?}: ended after {:?}", done - woken_at);
        }
    }

    #[test]
    fn windows_model_the_flag_alone_ends_a_sliced_wait() {
        let (s, _peer) = server(Some(crate::transport::ABORT_SLICE));
        let flag = s.wake_flag();
        let rx = wait_on_thread(s);
        std::thread::sleep(Duration::from_millis(200));
        let set_at = Instant::now();
        flag.store(true, Ordering::SeqCst);
        let (r, done) = rx.recv_timeout(Duration::from_secs(3)).expect("the flag did not end the sliced wait");
        assert!(matches!(r, Err(Error::ConnectionClosed { .. })), "{r:?}");
        assert!(done - set_at < Duration::from_secs(1), "ended after {:?}", done - set_at);
    }
}
