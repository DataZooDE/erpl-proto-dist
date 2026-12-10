//! The transport seam: one trait behind which either the classic NI/CPI-C
//! transport (`NiTransport`) or the WebSocket transport (`WsTransport`) carries
//! RFC_PRO records, so the shared logon/call/metadata code in `client.rs` runs
//! over either.
//!
//! Everything above the record boundary -- logon, calls, metadata -- is
//! transport-agnostic. A transport's job is exactly two things: send one
//! plaintext RFC_PRO record (doing any framing/SNC/TLS itself), and receive one.

use crate::client::ConnectionParams;
use crate::error::{Error, Result};
use erpl_proto_wire::appc::{AppcFunction, AppcRecord, APPC_HEADER_LEN};
use erpl_proto_wire::ni::{encode_frame, NiDecoder};
use erpl_proto_wire::templates;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Offset of the conversation ID within the APPC header (spec APPC-3).
const CONVERSATION_ID_OFFSET: usize = 40;
pub(crate) const CONVERSATION_ID_LEN: usize = 8;

/// Offset of the protection-level flag in an APPC header.
#[cfg(feature = "snc")]
const SNC_FLAG_OFFSET: usize = 10;
/// Value of that flag on the initialize record when SNC is to follow.
#[cfg(feature = "snc")]
const SNC_REQUESTED: u8 = 0x21;

/// A carrier for RFC_PRO records, hiding whether the bytes travel over classic
/// CPI-C (with APPC headers, NI framing, and optional SNC) or over a WebSocket.
///
/// The two methods that matter are `send_record`/`recv_record`; everything the
/// client does post-handshake goes through them. `deallocate` is the only other
/// wire action, and it is a no-op on transports that have no such record.
pub(crate) trait Transport: Send {
    /// Send one RFC_PRO record, reporting how much of `data` reached the wire.
    ///
    /// `sent` is advanced as the record goes out, **including when the call
    /// then fails**: a payload split into fragments (spec APPC-6) can have
    /// several of them accepted before a later one breaks, and those bytes
    /// really did travel. Counting per record rather than per byte is
    /// deliberate — a record torn mid-write never arrives, so it is right that
    /// it counts for nothing.
    fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()>;

    /// Send one RFC_PRO record (plaintext; the transport does any framing/SNC).
    fn send_record(&mut self, data: &[u8]) -> Result<()> {
        let mut ignored = 0;
        self.send_record_counted(data, &mut ignored)
    }
    /// Receive one RFC_PRO record, with as much as the transport can say
    /// about what kind of record it was.
    fn recv_record(&mut self, during: &'static str) -> Result<(RecordKind, Vec<u8>)>;
    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()>;
    /// Changes only how long a read may wait (`None`: without limit); writes
    /// keep their bound. The default leaves the transport as it is.
    fn set_read_timeout(&self, _timeout: Option<Duration>) -> std::io::Result<()> {
        Ok(())
    }
    /// For diagnostics (classic returns the 8-char conversation id; ws returns
    /// "" or a label).
    fn conversation_id_display(&self) -> String;
    /// Sends a graceful close. The classic transport emits an APPC Deallocate
    /// record; a WebSocket has no such record, so the default does nothing.
    fn deallocate(&mut self) -> Result<()> {
        Ok(())
    }

    /// A handle that can cancel a call in flight, from another thread.
    ///
    /// `None` where the transport has no such record. Refusing to hand one out
    /// is the honest answer there: a `cancel` that quietly did nothing would
    /// leave the caller believing expensive ABAP had been stopped.
    fn cancel_handle(&self) -> Result<Option<CancelHandle>> {
        Ok(None)
    }
}

/// What a received record is, as far as the transport can tell.
///
/// Coarser than the APPC function on purpose — a WebSocket has no such byte —
/// but not a bare "is it data": collapsing every control record into one flag
/// meant a `Deallocate` arriving after a cancel was reported as *the cancel
/// having worked*. Anything that is not specifically the cancel acknowledgement
/// has to stay distinguishable so it can fail loudly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RecordKind {
    /// Carries RFC_PRO application data.
    Data,
    /// The server's acknowledgement of a cancel (spec CAN-1, APPC `0xd6`).
    Canceled,
    /// Any other control record. Post-handshake this is an error.
    Control,
}

impl RecordKind {
    pub(crate) fn carries_data(self) -> bool {
        matches!(self, RecordKind::Data)
    }
}

/// Cancels the call in flight on one conversation (spec CAN-1).
///
/// Deliberately separate from [`Connection`], which is borrowed exclusively
/// for the duration of a call: the point of a cancel is that it happens
/// *while* that borrow is outstanding, so it cannot go through the same
/// object. It owns its own duplicate of the socket, and writes to it while the
/// calling thread reads — which is sound because TCP is full-duplex and the
/// reference implementation does exactly this rather than opening a second
/// connection.
///
/// The conversation is over once this is used: the server answers the blocked
/// reader with `Canceled` and nothing more. Sending twice is harmless but
/// pointless.
pub struct CancelHandle {
    stream: TcpStream,
    conversation_id: [u8; CONVERSATION_ID_LEN],
    /// Shared with the `Connection`: false once the conversation has ended,
    /// whether by being closed or by an earlier cancel.
    ///
    /// The handle owns a duplicate of the socket, so without this it would
    /// happily write a cancel record to a conversation that no longer exists
    /// and report success for having stopped nothing.
    pub(crate) conversation_open: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Shared with the `Connection`: true from the moment a call's request is
    /// sent until its final reply record has been read. A cancel outside that
    /// window has nothing to stop, and sent anyway it would reach an idle
    /// conversation and be reported as a cancel that worked.
    pub(crate) call_active: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Shared with the transport's writer, so the cancel record is never
    /// written into the middle of another frame -- a large request or a
    /// callback's answer going out on the same socket.
    write_lock: std::sync::Arc<std::sync::Mutex<()>>,
    /// Shared with the transport: true for the whole of one record's write,
    /// every fragment of it. The write lock is taken per frame, so it alone
    /// let a cancel in between two fragments of one request.
    writing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Shared with the transport: set by [`Self::abort`]. On Windows a
    /// `shutdown` of this duplicate (`WSADuplicateSocket`) does not wake a
    /// `recv` blocked on the original, so the reader waits in short slices
    /// and checks this between them ([`read_abortable`]).
    aborted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

/// What [`CancelHandle::try_cancel_in_flight`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelOutcome {
    /// The cancel record is on the wire.
    Sent,
    /// No call is in flight: its request has not gone out, or its final reply
    /// has already been read. The reference refuses this as
    /// `RFC_ILLEGAL_STATE`.
    Idle,
    /// A record is still being written (the request, or a callback's
    /// answer), or the socket's send buffer has no room for the cancel
    /// record. A cancel cannot go into the middle of a record, and waiting
    /// would stall for as long as a peer that stopped reading keeps the
    /// writer blocked -- so the cancel is refused rather than queued, and the
    /// caller may try again.
    Busy,
}

impl CancelHandle {
    /// Cancels the call in flight, if there is one: `Ok(false)` when none is
    /// (the reference refuses that case as `RFC_ILLEGAL_STATE`), `Ok(true)`
    /// once the cancel record is on the wire. A request still being written
    /// counts as "none" here; [`Self::try_cancel_in_flight`] tells them apart.
    pub fn cancel_in_flight(&mut self) -> Result<bool> {
        self.try_cancel_in_flight().map(|o| o == CancelOutcome::Sent)
    }

    /// As [`Self::cancel_in_flight`], never waiting on the writer.
    pub fn try_cancel_in_flight(&mut self) -> Result<CancelOutcome> {
        if !self.call_active.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(CancelOutcome::Idle);
        }
        let lock = self.write_lock.clone();
        let guard = match lock.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(CancelOutcome::Busy),
        };
        // Checked under the lock: the writer raises it under the same lock
        // before its first frame, so seeing it clear here means no record is
        // part-written.
        if self.writing.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(CancelOutcome::Busy);
        }
        let outcome = self.send_cancel_record_nonblocking()?;
        drop(guard);
        Ok(outcome)
    }

    /// Wakes a reader blocked on this conversation by shutting the socket
    /// down, both ways. The call in flight then fails as a communication
    /// failure and the conversation is over.
    ///
    /// For a caller that has given up on the call altogether -- closing the
    /// connection while another thread waits on it -- rather than one asking
    /// the server to stop: a cancel needs a peer that answers, and a peer that
    /// vanished without closing never does.
    pub fn abort(&self) -> std::io::Result<()> {
        self.conversation_open
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // Before the shutdown, so a Windows reader whose slice ends in between
        // already sees it.
        self.aborted.store(true, std::sync::atomic::Ordering::SeqCst);
        self.stream.shutdown(std::net::Shutdown::Both)
    }

    /// Sends the cancel record. Returns once it is on the wire, not once the
    /// server has acted on it — the thread blocked in the call is the one that
    /// learns the outcome, as `Error::Canceled`. Waits for a frame being
    /// written to finish; [`Self::try_cancel_in_flight`] does not.
    pub fn cancel(&mut self) -> Result<()> {
        let lock = self.write_lock.clone();
        let _frame = lock.lock().unwrap_or_else(|e| e.into_inner());
        self.send_cancel_record()
    }

    /// The writer's lock, so a test can stand in for a request that is still
    /// being written.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn writer_lock_for_test(&self) -> std::sync::Arc<std::sync::Mutex<()>> {
        self.write_lock.clone()
    }

    /// Writes the record without ever blocking; the caller holds the write
    /// lock. `Busy` when the send buffer has no room for it at all. A record
    /// that only partly fits cannot be taken back, and the rest is not worth
    /// waiting for on a peer that is not reading: the socket is shut down,
    /// which ends the call as surely as the cancel would have.
    fn send_cancel_record_nonblocking(&mut self) -> Result<CancelOutcome> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            if !self.conversation_open.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(Error::ConversationClosed);
            }
            let framed = self.cancel_frame();
            let fd = self.stream.as_raw_fd();
            let mut off = 0usize;
            while off < framed.len() {
                // SAFETY: a valid socket descriptor this handle owns, and a
                // buffer of the given length.
                let n = unsafe {
                    libc::send(
                        fd,
                        framed[off..].as_ptr() as *const libc::c_void,
                        framed.len() - off,
                        libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                    )
                };
                if n >= 0 {
                    off += n as usize;
                    continue;
                }
                let err = std::io::Error::last_os_error();
                match err.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock if off == 0 => return Ok(CancelOutcome::Busy),
                    std::io::ErrorKind::WouldBlock => {
                        let _ = self.abort();
                        return Err(Error::Io(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "the cancel record only partly fitted the send buffer; the connection was shut down",
                        )));
                    }
                    _ => return Err(Error::Io(err)),
                }
            }
            self.conversation_open
                .store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(CancelOutcome::Sent)
        }
        // Not Windows-non-blocking, deliberately (crew round 6, F9). A
        // duplicated Windows socket shares its blocking mode with the
        // original, so switching it for this one write would make the
        // transport's own reads non-blocking under its feet, and there is no
        // per-call MSG_DONTWAIT. The write is 84 bytes and blocks only when
        // the send buffer is already full -- a peer that has stopped reading
        // -- and SO_SNDTIMEO (the core's 60 s write bound) ends it. That is
        // the documented limit on non-unix targets (spec CAN-1).
        #[cfg(not(unix))]
        {
            self.send_cancel_record().map(|()| CancelOutcome::Sent)
        }
    }

    fn cancel_frame(&self) -> Vec<u8> {
        let mut header = templates::CANCEL_HEADER;
        header[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN]
            .copy_from_slice(&self.conversation_id);
        let mut framed = Vec::with_capacity(header.len() + 4);
        encode_frame(&header, &mut framed);
        framed
    }

    /// Writes the record; the caller holds the write lock.
    fn send_cancel_record(&mut self) -> Result<()> {
        if !self.conversation_open.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::ConversationClosed);
        }
        let framed = self.cancel_frame();
        self.stream.write_all(&framed)?;
        self.stream.flush()?;
        // Only once the record is actually out. Marking it beforehand would
        // leave a failed write looking like a conversation that had been
        // cancelled.
        self.conversation_open
            .store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

/// A reader whose underlying socket carries the read timeout, so a retried
/// read can honour it.
pub(crate) trait SocketBacked: Read {
    fn socket(&self) -> &TcpStream;
}

impl SocketBacked for TcpStream {
    fn socket(&self) -> &TcpStream {
        self
    }
}

/// One `read`, retried while a signal interrupts it, within the socket's own
/// read timeout.
///
/// `read_exact` and `write_all` already retry `EINTR`; a bare `read` does not,
/// and a socket with a receive timeout returns `EINTR` even when the handler
/// was installed with `SA_RESTART`. Without the retry a signal landing during
/// a read -- a Ruby thread switch, a profiler, `SIGCHLD` -- failed the logon,
/// the call or the registration as an I/O error, and with it the connection.
///
/// The retry must not restart the timeout: the kernel waits a fresh
/// `SO_RCVTIMEO` on every `read`, so under signals arriving faster than the
/// timeout a bounded read never ended (crew round 5). The time already waited
/// is therefore carried across retries -- each retry gets only what is left,
/// and none left is a timeout. With no read timeout the wait stays unbounded,
/// as it was asked to be. The socket's timeout is restored afterwards.
pub(crate) fn read_retrying<R: SocketBacked + ?Sized>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let started = std::time::Instant::now();
    // The configured timeout, once a retry has had to shorten it.
    let mut shortened: Option<Duration> = None;
    let outcome = loop {
        match reader.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                // No `?` in here: once a retry has shortened the timeout, every
                // way out of the loop must reach the restore below, or later
                // reads time out early with no visible cause.
                let configured = match shortened {
                    Some(t) => Some(t),
                    None => match reader.socket().read_timeout() {
                        Ok(t) => t,
                        Err(e) => break Err(e),
                    },
                };
                let Some(configured) = configured else { continue };
                shortened = Some(configured);
                match configured.checked_sub(started.elapsed()) {
                    Some(left) if !left.is_zero() => {
                        if let Err(e) = reader.socket().set_read_timeout(Some(left)) {
                            break Err(e);
                        }
                    }
                    _ => {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "read timed out (interrupted by signals)",
                        ))
                    }
                }
            }
            other => break other,
        }
    };
    if let Some(configured) = shortened {
        let _ = reader.socket().set_read_timeout(Some(configured));
    }
    outcome
}

/// How long one wait lasts before it looks at the abort flag, where the
/// platform needs that ([`default_abort_slice`]).
pub(crate) const ABORT_SLICE: Duration = Duration::from_millis(250);

/// Whether reads wait in slices to notice an abort: on Windows, where a
/// `shutdown` through a duplicated handle (`WSADuplicateSocket`) does not
/// wake a `recv` blocked on the original. Elsewhere the shutdown does, and a
/// read is one wait. Tests turn slicing on everywhere.
pub(crate) fn default_abort_slice() -> Option<Duration> {
    if cfg!(windows) {
        Some(ABORT_SLICE)
    } else {
        None
    }
}

/// [`read_retrying`], and an abort that wakes it on every platform.
///
/// With `slice` `None` this is exactly `read_retrying`: on Unix
/// [`CancelHandle::abort`] shuts the socket down and the blocked `recv`
/// returns at once. With `Some(slice)` -- Windows, where that shutdown never
/// reached the reader and a call to a vanished peer hung for good -- the
/// read waits in slices within the socket's own timeout and returns
/// end-of-stream once `aborted` is set: the same `ConnectionClosed` the Unix
/// shutdown produces. The configured timeout is restored on every way out,
/// and a finite one keeps its deadline (`TimedOut` when it passes).
pub(crate) fn read_abortable(
    stream: &mut TcpStream,
    buf: &mut [u8],
    aborted: &std::sync::atomic::AtomicBool,
    slice: Option<Duration>,
) -> std::io::Result<usize> {
    let Some(slice) = slice else {
        return read_retrying(stream, buf);
    };
    use std::sync::atomic::Ordering;
    let configured = stream.read_timeout()?;
    let deadline = configured.map(|t| std::time::Instant::now() + t);
    let outcome = loop {
        if aborted.load(Ordering::SeqCst) {
            break Ok(0);
        }
        let this_wait = match deadline {
            None => slice,
            Some(d) => {
                let left = d.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out"));
                }
                left.min(slice)
            }
        };
        if let Err(e) = stream.set_read_timeout(Some(this_wait)) {
            break Err(e);
        }
        match stream.read(buf) {
            Ok(n) => break Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            // A shutdown that does reach the reader shows as an error here;
            // after an abort it is the abort.
            Err(_) if aborted.load(Ordering::SeqCst) => break Ok(0),
            Err(e) => break Err(e),
        }
    };
    let _ = stream.set_read_timeout(configured);
    outcome
}

/// The classic NI/CPI-C transport: an APPC conversation over an NI-framed TCP
/// stream, optionally protected end to end by SNC.
pub(crate) struct NiTransport {
    stream: TcpStream,
    decoder: NiDecoder,
    conversation_id: [u8; CONVERSATION_ID_LEN],
    /// Held for each frame written, and shared with any [`CancelHandle`], so a
    /// cancel record cannot interleave with a frame (it writes on a duplicate
    /// of this socket, from another thread).
    write_lock: std::sync::Arc<std::sync::Mutex<()>>,
    /// True for the whole of one record's write; see [`CancelHandle`].
    writing: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Set by [`CancelHandle::abort`]; read between slices on Windows.
    aborted: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Slice length for [`read_abortable`]; see [`default_abort_slice`].
    abort_slice: Option<Duration>,
    /// Established SNC context, once negotiated. While it is `Some`, every
    /// data payload is wrapped on the way out and unwrapped on the way in.
    #[cfg(feature = "snc")]
    snc: Option<erpl_proto_snc::SncContext>,
    /// Number of SNC frames sent; only the first announces the partner,
    /// extending the header (spec SNC-4, SNC-9).
    #[cfg(feature = "snc")]
    snc_frames_sent: usize,
}

impl NiTransport {
    /// TCP-connects and runs the full APPC handshake, leaving the transport
    /// ready for a logon record. This is the current `Connection::open` body
    /// minus the logon step.
    pub(crate) fn connect(params: &ConnectionParams) -> Result<Self> {
        check_addressing(params)?;
        let addr = format!("{}:{}", params.host, crate::client::gateway_port(params));
        // Resolve explicitly so `connect_timeout` can be honoured; the plain
        // `connect` has no timeout and would wait on the OS default.
        let target = addr.to_socket_addrs()?.next().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("cannot resolve {addr}"))
        })?;
        let stream = TcpStream::connect_timeout(&target, params.connect_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(params.io_timeout))?;
        stream.set_write_timeout(Some(params.io_timeout))?;

        let mut transport = Self::wrap(stream);
        transport.routing_handshake(params)?;
        transport.appc_initialize(params)?;
        transport.appc_allocate(params)?;
        #[cfg(feature = "snc")]
        transport.establish_snc(params)?;
        Ok(transport)
    }

    /// As [`NiTransport::connect`], but reaching the gateway through a
    /// SAProuter. This is the current `Connection::open_via_router` body minus
    /// the logon step.
    pub(crate) fn connect_via_router(params: &ConnectionParams, route: &str) -> Result<Self> {
        check_addressing(params)?;
        use erpl_proto_wire::router;

        let mut hops = router::parse_route(route).map_err(|e| Error::UnexpectedRecord {
            during: "saprouter route",
            got: e.to_string(),
        })?;
        // The destination is the last hop; the route string carries only the
        // routers, as the SDK's `saprouter` parameter does.
        hops.push(router::Hop::new(
            params.host.clone(),
            crate::client::gateway_port(params).to_string(),
        ));
        let request = router::build_ni_route(&hops).map_err(|e| Error::UnexpectedRecord {
            during: "saprouter route",
            got: e.to_string(),
        })?;

        let first = &hops[0];
        let addr = format!("{}:{}", first.host, first.service);
        let target = addr.to_socket_addrs()?.next().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("cannot resolve {addr}"))
        })?;
        let stream = TcpStream::connect_timeout(&target, params.connect_timeout)?;
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(params.io_timeout))?;
        stream.set_write_timeout(Some(params.io_timeout))?;

        let mut transport = Self::wrap(stream);

        transport.send_frame(&request)?;
        let reply = transport.recv_frame("saprouter route")?;
        if !router::is_pong(&reply) {
            // The router reports refusals as readable text, which is the only
            // thing that distinguishes "denied by the route table" from a
            // network failure.
            return Err(Error::UnexpectedRecord {
                during: "saprouter route",
                got: String::from_utf8_lossy(&reply).trim().to_string(),
            });
        }

        // Past the router the conversation is exactly a direct one.
        transport.routing_handshake(params)?;
        transport.appc_initialize(params)?;
        transport.appc_allocate(params)?;
        #[cfg(feature = "snc")]
        transport.establish_snc(params)?;
        Ok(transport)
    }

    /// Wraps an already-open stream with no handshake, for tests that need a
    /// connection without a live server. The conversation id is empty; only
    /// operations that do not touch the wire are valid on the result.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn from_stream_for_test(stream: TcpStream) -> Self {
        Self::wrap(stream)
    }

    /// The one place the field set is written.
    fn wrap(stream: TcpStream) -> Self {
        Self {
            stream,
            decoder: NiDecoder::new(),
            conversation_id: [b' '; CONVERSATION_ID_LEN],
            write_lock: std::sync::Arc::new(std::sync::Mutex::new(())),
            writing: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            aborted: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            abort_slice: default_abort_slice(),
            #[cfg(feature = "snc")]
            snc: None,
            #[cfg(feature = "snc")]
            snc_frames_sent: 0,
        }
    }

    // -- transport ---------------------------------------------------------

    fn send_frame(&mut self, payload: &[u8]) -> Result<()> {
        let mut framed = Vec::with_capacity(payload.len() + 4);
        encode_frame(payload, &mut framed);
        let _frame = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.stream.write_all(&framed)?;
        Ok(())
    }

    /// Reads until one complete NI frame is available.
    fn recv_frame(&mut self, during: &'static str) -> Result<Vec<u8>> {
        loop {
            if let Some(frame) = self.decoder.next_frame()? {
                return Ok(frame.to_vec());
            }
            let mut buf = [0u8; 16 * 1024];
            let n = read_abortable(&mut self.stream, &mut buf, &self.aborted, self.abort_slice)?;
            if n == 0 {
                return Err(Error::ConnectionClosed { during });
            }
            self.decoder.push(&buf[..n]);
        }
    }

    /// Negotiates an SNC context, if one is configured.
    ///
    /// Spec SNC-4: tokens travel as `SNCFRAME` records inside ordinary APPC
    /// data records, under a header whose byte 10 is `0x28`. The exchange runs
    /// until GSS reports the context established.
    #[cfg(feature = "snc")]
    fn establish_snc(&mut self, params: &ConnectionParams) -> Result<()> {
        use erpl_proto_snc::{encode_frame, FrameKind, SncContext};

        let Some(config) = params.snc.as_ref() else {
            return Ok(());
        };
        let mut context = SncContext::new(config).map_err(|e| Error::Snc(e.to_string()))?;

        // Bounded so a peer that keeps asking for another round cannot spin
        // forever; real exchanges take two or three.
        const MAX_ROUNDS: usize = 8;
        let mut input: Option<Vec<u8>> = None;

        for round in 1..=MAX_ROUNDS {
            let token = context
                .step(input.as_deref())
                .map_err(|e| Error::Snc(e.to_string()))?;

            let Some(token) = token else { break };
            // Only the opening record announces the partner.
            let announcement = if self.snc_frames_sent == 0 {
                Some(
                    context
                        .exported_partner_name()
                        .map_err(|e| Error::Snc(e.to_string()))?,
                )
            } else {
                None
            };
            let mut frame = encode_frame(FrameKind::InitiatorToken, announcement.as_deref(), &token)
                .map_err(|e| Error::Snc(e.to_string()))?;
            // Spec PRO-4 applies to SNC records as much as to RFC_PRO ones:
            // without the length trailer the gateway answers with an empty
            // record and says nothing about why.
            erpl_proto_wire::cpic::append_trailer(&mut frame);
            self.snc_frames_sent += 1;
            self.send_appc_record(&erpl_proto_wire::snc_templates::SNC_TOKEN_HEADER, &frame, &mut 0)?;

            if context.is_established() {
                break;
            }

            let (function, data) = self.recv_appc_record("SNC handshake")?;
            let payload = snc_handshake_reply(function, &data, round)?;
            input = Some(payload.to_vec());
        }

        if !context.is_established() {
            return Err(Error::Snc(
                "the SNC context did not establish within the permitted rounds".into(),
            ));
        }
        self.snc = Some(context);
        Ok(())
    }

    /// Sends an APPC record built from a recorded header template, with the
    /// conversation ID substituted (spec APPC-3).
    fn send_appc_record(
        &mut self,
        header: &[u8; APPC_HEADER_LEN],
        data: &[u8],
        sent: &mut usize,
    ) -> Result<()> {
        // Spec APPC-6 applies outbound as well as inbound, with its own rule.
        // An oversized record is not refused with a message: the server closes
        // the connection, which reads as a network fault.
        if data.len() > erpl_proto_wire::appc::MAX_FRAGMENT_BYTES {
            return self.send_fragmented(data, sent);
        }

        crate::client::trace_record(">> send", data);
        let mut frame = Vec::with_capacity(APPC_HEADER_LEN + data.len());
        frame.extend_from_slice(header);
        frame[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN]
            .copy_from_slice(&self.conversation_id);
        frame.extend_from_slice(data);
        self.send_frame(&frame)?;
        *sent += data.len();
        Ok(())
    }

    /// Sends application data too large for one record (spec APPC-6).
    ///
    /// Each fragment goes as a `0x08` record carrying its own length, and an
    /// empty `0x09` record ends the send. The fragment headers are the
    /// recorded ones rather than the ordinary data header with its function
    /// byte changed: they differ in four other positions too.
    fn send_fragmented(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
        use erpl_proto_wire::frag_templates::{
            FRAGMENT_END_HEADER, FRAGMENT_HEADER, FRAGMENT_LENGTH_OFFSET,
        };

        for fragment in erpl_proto_wire::appc::fragments(data) {
            let mut frame = Vec::with_capacity(APPC_HEADER_LEN + fragment.len());
            frame.extend_from_slice(&FRAGMENT_HEADER);
            frame[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN]
                .copy_from_slice(&self.conversation_id);
            frame[FRAGMENT_LENGTH_OFFSET..FRAGMENT_LENGTH_OFFSET + 4]
                .copy_from_slice(&(fragment.len() as u32).to_be_bytes());
            frame.extend_from_slice(fragment);
            self.send_frame(&frame)?;
            // Counted per fragment: one that got through is on the wire even
            // if a later one fails.
            *sent += fragment.len();
        }

        let mut end = FRAGMENT_END_HEADER;
        end[CONVERSATION_ID_OFFSET..CONVERSATION_ID_OFFSET + CONVERSATION_ID_LEN]
            .copy_from_slice(&self.conversation_id);
        // The terminator carries no data, and the length field holds the
        // fragment size rather than a payload length.
        end[FRAGMENT_LENGTH_OFFSET..FRAGMENT_LENGTH_OFFSET + 4]
            .copy_from_slice(&(erpl_proto_wire::appc::MAX_FRAGMENT_BYTES as u32).to_be_bytes());
        self.send_frame(&end)
    }

    fn recv_appc_record(&mut self, during: &'static str) -> Result<(AppcFunction, Vec<u8>)> {
        let mut frame = self.recv_frame(during)?;
        let (function, header_len) = {
            let record = AppcRecord::parse(&frame)?;
            (record.function, record.header.len())
        };
        // The payload is the frame less its header: the header is drained
        // off the front of the buffer already in hand rather than the payload
        // copied into a new one. One of three copies every reply byte used
        // to make on the way to the parser (issue #61).
        frame.drain(..header_len);
        let data = frame;

        // Once the context is up every payload arrives wrapped, so unwrapping
        // happens here rather than at each call site -- there is no path that
        // should see ciphertext.
        #[cfg(feature = "snc")]
        if let Some(context) = self.snc.as_mut() {
            if function.carries_data() && !data.is_empty() {
                let (kind, payload) = erpl_proto_snc::decode_frame_kind(&data)
                    .map_err(|e| Error::Snc(e.to_string()))?;
                if kind != erpl_proto_snc::FrameKind::Wrapped {
                    return Err(Error::Snc(format!(
                        "expected wrapped data on an established context, got {kind:?}"
                    )));
                }
                let plain = context
                    .unwrap(payload)
                    .map_err(|e| Error::Snc(e.to_string()))?;
                crate::client::trace_record("<< recv", &plain);
                return Ok((function, plain));
            }
        }
        crate::client::trace_record("<< recv", &data);
        Ok((function, data))
    }

    /// Sends a data record, wrapping it when SNC is established.
    ///
    /// `sent` counts **RFC_PRO payload** bytes, not what the socket carried:
    /// framing and any SNC wrapper are transport overhead, and a byte count
    /// that changed when security was switched on would not be comparable.
    fn send_data_record(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
        #[cfg(feature = "snc")]
        if self.snc.is_some() {
            let wrapped = {
                let context = self.snc.as_mut().expect("checked");
                context.wrap(data).map_err(|e| Error::Snc(e.to_string()))?
            };
            self.snc_frames_sent += 1;
            let mut frame = erpl_proto_snc::encode_frame(erpl_proto_snc::FrameKind::Wrapped, None, &wrapped)
                .map_err(|e| Error::Snc(e.to_string()))?;
            erpl_proto_wire::cpic::append_trailer(&mut frame);
            // The wrapped frame is one record, so it either arrived or it did
            // not; on success the payload it carried is `data`.
            let mut wrapped = 0;
            self.send_appc_record(
                &erpl_proto_wire::snc_templates::SNC_DATA_HEADER,
                &frame,
                &mut wrapped,
            )?;
            *sent += data.len();
            return Ok(());
        }
        self.send_appc_record(&templates::DATA_HEADER, data, sent)
    }

    // -- handshake ---------------------------------------------------------

    fn routing_handshake(&mut self, params: &ConnectionParams) -> Result<()> {
        // The address this socket actually left from, as the reference sends.
        let local_ip = match self.stream.local_addr().map(|a| a.ip()) {
            Ok(std::net::IpAddr::V4(v4)) => v4.octets(),
            // Only IPv4 has been captured; an IPv6 socket keeps the loopback
            // the template carries rather than inventing an encoding.
            _ => [127, 0, 0, 1],
        };
        let frame = templates::routing_handshake(
            local_ip,
            &crate::client::hostname(),
            &params.program,
        );
        self.send_frame(&frame)?;
        self.recv_frame("routing handshake")?;
        Ok(())
    }

    fn appc_initialize(&mut self, params: &ConnectionParams) -> Result<()> {
        // Spec APPC-7: the gateway routes to the host and instance announced
        // here. A template replaying the capture machine's `localhost:sapdp00`
        // sent every caller to the gateway's own instance 00.
        #[allow(unused_mut)]
        let (mut header, data) =
            templates::initialize(&params.host, &params.sysnr, &crate::client::os_user())
                .map_err(handshake_error)?;
        // Header byte 10 announces the protection level. It is 0x01 for a plain
        // conversation and 0x21 when SNC follows; without the announcement the
        // secure gateway answers without a conversation ID and the handshake
        // dies at the very first record.
        #[cfg(feature = "snc")]
        if params.snc.is_some() {
            header[SNC_FLAG_OFFSET] = SNC_REQUESTED;
        }
        self.send_appc_record(&header, &data, &mut 0)?;

        let frame = self.recv_frame("APPC initialize")?;
        let record = AppcRecord::parse(&frame)?;
        if record.function != AppcFunction::Initialize {
            return Err(Error::UnexpectedRecord {
                during: "APPC initialize",
                got: record.function.to_string(),
            });
        }
        // Spec APPC-3: the server assigns the conversation ID here and the
        // client must echo it on every subsequent record.
        let id = record.conversation_id().ok_or(Error::UnexpectedRecord {
            during: "APPC initialize",
            got: "response without a conversation ID".into(),
        })?;
        self.conversation_id.copy_from_slice(id);
        Ok(())
    }

    fn appc_allocate(&mut self, params: &ConnectionParams) -> Result<()> {
        let (header, data) = templates::set_partner_lu(&params.host).map_err(handshake_error)?;
        self.send_appc_record(&header, &data, &mut 0)?;
        self.send_appc_record(&templates::ALLOCATE_HEADER, &[], &mut 0)?;

        let (function, payload) = self.recv_appc_record("APPC allocate")?;
        check_allocate_reply(function, &payload)
    }
}

/// A handshake that cannot be built from the caller's addressing is refused
/// before a byte is sent, as the reference refuses it -- and classified, as the
/// reference classifies it, as a communication failure.
pub(crate) fn handshake_error(e: erpl_proto_wire::templates::HandshakeError) -> Error {
    use erpl_proto_wire::templates::HandshakeError;
    match e {
        // `RFC_INVALID_PARAMETER` in the reference, refused before connecting.
        HandshakeError::Sysnr(_) => Error::InvalidParameter { message: e.to_string() },
        // `RFC_COMMUNICATION_FAILURE` in the reference ("converting to/from
        // net format failed"), which is how every binding reports `Io`.
        _ => Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)),
    }
}

/// Refuses addressing the handshake cannot carry before anything is dialled,
/// as the reference does: a malformed instance number (the port is derived
/// from it, and a fallback to `0` connected to instance 00), and a host the
/// Initialize record cannot hold.
pub(crate) fn check_addressing(params: &ConnectionParams) -> Result<()> {
    erpl_proto_wire::templates::sysnr_digits(&params.sysnr).map_err(handshake_error)?;
    erpl_proto_wire::templates::check_partner_host(&params.host).map_err(handshake_error)
}

/// Spec APPC-8: a gateway that cannot reach the partner still answers with an
/// **Allocate** record, and puts its `*ERR*` diagnostic in the payload. The
/// function code alone therefore says nothing; ignoring the payload let the
/// logon proceed on a conversation the gateway had already given up, and the
/// caller saw `RFC_PRO field at offset 0 is truncated` instead of the cause
/// (erpl-pyrfc-issues #3). A successful Allocate carries no payload.
pub(crate) fn check_allocate_reply(function: AppcFunction, payload: &[u8]) -> Result<()> {
    if let Some(err) = erpl_proto_wire::cpic::parse_gateway_error(payload) {
        return Err(Error::Gateway {
            message: err.message,
            location: err.location,
        });
    }
    if function != AppcFunction::Allocate {
        return Err(Error::UnexpectedRecord {
            during: "APPC allocate",
            got: function.to_string(),
        });
    }
    Ok(())
}

impl Transport for NiTransport {
    fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
        // Raised under the write lock, before the first frame, and lowered
        // after the last, so a cancel can only fall between records.
        {
            let _frame = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.writing.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        struct Lower(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Lower {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _lower = Lower(self.writing.clone());
        self.send_data_record(data, sent)
    }

    fn recv_record(&mut self, during: &'static str) -> Result<(RecordKind, Vec<u8>)> {
        let (function, data) = self.recv_appc_record(during)?;
        let kind = match function {
            f if f.carries_data() => RecordKind::Data,
            erpl_proto_wire::appc::AppcFunction::Canceled => RecordKind::Canceled,
            _ => RecordKind::Control,
        };
        Ok((kind, data))
    }

    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.stream.set_read_timeout(Some(timeout))?;
        self.stream.set_write_timeout(Some(timeout))?;
        Ok(())
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.stream.set_read_timeout(timeout)
    }

    fn conversation_id_display(&self) -> String {
        String::from_utf8_lossy(&self.conversation_id).into_owned()
    }

    fn deallocate(&mut self) -> Result<()> {
        self.send_appc_record(&templates::DEALLOCATE_HEADER, &[], &mut 0)
    }

    fn cancel_handle(&self) -> Result<Option<CancelHandle>> {
        // SNC wraps every *data* payload, but a cancel carries none: the
        // record is a bare header, so it needs no context and the handle stays
        // a plain socket even on a protected conversation. Measured rather
        // than assumed — `live_snc::a_call_over_snc_can_be_cancelled` cancels
        // a call on an SNC conversation and the server acts on it.
        Ok(Some(CancelHandle {
            stream: self.stream.try_clone()?,
            conversation_id: self.conversation_id,
            // Replaced by `Connection::cancel_handle` with the connection's
            // own flag; a handle built straight off a transport has nobody to
            // share it with.
            conversation_open: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            // Likewise replaced by `Connection::cancel_handle`. Alone, a
            // handle cannot know, so it behaves as before: always willing.
            call_active: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
            write_lock: self.write_lock.clone(),
            writing: self.writing.clone(),
            aborted: self.aborted.clone(),
        }))
    }
}

/// A scripted mock transport for tests that exercise the shared-cache /
/// self-heal logic in `client.rs` without a live server (spec:
/// `docs/plan-metadata-cache.md`, Phase 0).
///
/// Serves a queued sequence of already-built RFC_PRO reply records
/// (headerless -- see [`erpl_proto_wire::cpic::ProWriter::continuation`]) and
/// records every payload sent, into a handle a test can share across several
/// `Connection`s to count requests that actually "hit the wire" in total.
#[cfg(test)]
pub(crate) struct RecordingTransport {
    replies: std::collections::VecDeque<Vec<u8>>,
    sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
}

#[cfg(test)]
impl RecordingTransport {
    /// `sent` may be shared (via `Clone`) across several `RecordingTransport`s
    /// so a test can count requests across multiple connections as one total.
    pub(crate) fn new(
        replies: Vec<Vec<u8>>,
        sent: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    ) -> Self {
        Self {
            replies: replies.into(),
            sent,
        }
    }
}

#[cfg(test)]
impl Transport for RecordingTransport {
    fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
        self.sent
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(data.to_vec());
        *sent += data.len();
        Ok(())
    }

    fn recv_record(&mut self, during: &'static str) -> Result<(RecordKind, Vec<u8>)> {
        match self.replies.pop_front() {
            Some(data) => Ok((RecordKind::Data, data)),
            // The script ran dry: treated as the peer closing rather than a
            // panic, so a test that over-calls fails with a normal `Result`.
            None => Err(Error::ConnectionClosed { during }),
        }
    }

    fn set_io_timeout(&self, _timeout: Duration) -> std::io::Result<()> {
        Ok(())
    }

    fn conversation_id_display(&self) -> String {
        "TESTCONV".to_string()
    }
}

/// The WebSocket transport carries exactly one RFC_PRO record per WebSocket
/// message, and every message is "data" -- there are no APPC control records.
#[cfg(feature = "wsrfc")]
impl Transport for crate::wsrfc::WsTransport {
    fn send_record_counted(&mut self, data: &[u8], sent: &mut usize) -> Result<()> {
        // One record per WebSocket message: it either went whole or not at all.
        crate::wsrfc::WsTransport::send_record(self, data)?;
        *sent += data.len();
        Ok(())
    }

    fn recv_record(&mut self, _during: &'static str) -> Result<(RecordKind, Vec<u8>)> {
        // A WebSocket frame carries no APPC function, and wsRFC has no cancel
        // record, so every record that arrives is application data.
        let data = crate::wsrfc::WsTransport::recv_record(self)?;
        Ok((RecordKind::Data, data))
    }

    fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        crate::wsrfc::WsTransport::set_io_timeout(self, timeout)
    }

    fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        crate::wsrfc::WsTransport::set_read_timeout(self, timeout)
    }

    fn conversation_id_display(&self) -> String {
        String::new()
    }
}

#[cfg(feature = "snc")]
fn snc_handshake_reply(function: AppcFunction, data: &[u8], round: usize) -> Result<&[u8]> {
    use erpl_proto_snc::{decode_frame_kind, FrameKind};
    // Reuse the captured gateway diagnostic format (APPC-8). A recognized
    // rejection is not an SNC framing error, regardless of APPC function.
    if let Some(error) = erpl_proto_wire::cpic::parse_gateway_error(data) {
        return Err(Error::Gateway {
            message: format!("SNC handshake round {round}, APPC {function}: {}", error.message),
            location: error.location,
        });
    }
    if !function.carries_data() {
        return Err(Error::UnexpectedRecord {
            during: "SNC handshake",
            got: format!("APPC {function} at handshake round {round}"),
        });
    }
    if data.is_empty() {
        return Err(Error::Snc(format!(
            "handshake round {round}, APPC {function}: empty reply; no SNC token or gateway diagnostic received"
        )));
    }
    let (kind, payload) =
        decode_frame_kind(data).map_err(|e| Error::Snc(format!(
            "handshake round {round}, APPC {function}, {} reply bytes: {e}",
            data.len()
        )))?;
    // Only an acceptor token belongs here. Feeding anything else to
    // GSS would turn a protocol error into an opaque token failure.
    if kind != FrameKind::AcceptorToken {
        return Err(Error::Snc(format!(
            "handshake round {round}, APPC {function}: expected an acceptor token during the SNC handshake, got {kind:?}"
        )));
    }
    Ok(payload)
}

#[cfg(all(test, feature = "snc"))]
mod snc_reply_tests {
    use super::*;

    #[test]
    fn snc_gateway_rejection_preserves_diagnostic() {
        // Synthetic APPC-8-format diagnostic, not a live SNC rejection capture.
        let reply = b"*ERR*\x001\x00partner not reached\x00test gateway\x00*ERR*\x00";
        for function in [AppcFunction::Data, AppcFunction::Allocate] {
            let error = snc_handshake_reply(function, reply, 2).unwrap_err();
            assert!(matches!(error, Error::Gateway { ref message, ref location }
                if message.contains("partner not reached") && message.contains("round 2")
                    && message.contains(&format!("APPC {function}")) && location == "test gateway"), "{error}");
        }
    }

    #[test]
    fn snc_empty_data_reply_is_explicit_without_guessing_cause() {
        let error = snc_handshake_reply(AppcFunction::Data, &[], 2).unwrap_err().to_string();
        assert!(error.contains("empty reply"), "{error}");
        assert!(error.contains("round 2"), "{error}");
        assert!(error.contains("APPC Data"), "{error}");
        assert!(error.contains("no SNC token or gateway diagnostic received"), "{error}");
        assert!(!error.contains("not begin with SNCFRAME"), "{error}");
    }

    #[test]
    fn snc_unknown_and_malformed_replies_keep_frame_diagnostics() {
        for reply in [b"unknown private bytes".as_slice(), b"SNCFRAME".as_slice()] {
            let error = snc_handshake_reply(AppcFunction::Data, reply, 3).unwrap_err();
            assert!(matches!(error, Error::Snc(_)), "{error}");
            let message = error.to_string();
            assert!(message.contains("round 3, APPC Data"), "{message}");
            assert!(message.contains(&format!("{} reply bytes", reply.len())), "{message}");
            let framing_error = erpl_proto_snc::decode_frame_kind(reply).unwrap_err().to_string();
            assert!(message.ends_with(&framing_error), "{message}");
            assert!(!message.contains("private bytes"), "{message}");
        }
    }

    #[test]
    fn snc_acceptor_token_and_control_reply_keep_existing_behavior() {
        let frame = erpl_proto_snc::encode_frame(erpl_proto_snc::FrameKind::AcceptorToken, None, b"token").unwrap();
        assert_eq!(snc_handshake_reply(AppcFunction::Data, &frame, 1).unwrap(), b"token");
        assert!(matches!(snc_handshake_reply(AppcFunction::Allocate, &[], 1), Err(Error::UnexpectedRecord { .. })));
        let wrapped = erpl_proto_snc::encode_frame(erpl_proto_snc::FrameKind::Wrapped, None, b"token").unwrap();
        let error = snc_handshake_reply(AppcFunction::Data, &wrapped, 1).unwrap_err();
        assert!(matches!(error, Error::Snc(_)));
        assert!(error.to_string().contains("expected an acceptor token"));
        assert!(error.to_string().contains("round 1, APPC Data"));
    }
}

#[cfg(test)]
mod cancel_write_tests {
    use super::*;
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// Crew round 5, F4: a cancel is refused for the whole of a request's
    /// write, every fragment of it, not only while one frame is going out.
    /// The write lock is per frame, so it alone let a cancel in between two
    /// fragments of one request -- a `0xd5` in the middle of a request nobody
    /// has measured the gateway's answer to. The peer reads slowly, frame by
    /// frame, so the writer keeps releasing the lock between fragments.
    #[test]
    fn no_cancel_goes_out_between_the_fragments_of_one_request() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        // Small buffers on both ends (crew round 6, F10): the request cannot
        // sit whole in the kernel's loopback buffers, so the writer is still
        // writing while the cancels below are attempted, however fast the
        // machine, rather than only when the default buffers happen to fill.
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // 16 KiB: far below one 28 kB fragment, so no request fits, and
            // large enough to avoid the delayed-ACK crawl 4 KiB caused.
            let small: libc::c_int = 16 * 1024;
            for (fd, opt) in [(client.as_raw_fd(), libc::SO_SNDBUF), (peer.as_raw_fd(), libc::SO_RCVBUF)] {
                // SAFETY: valid sockets, an int-sized option value.
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        &small as *const libc::c_int as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    )
                };
                assert_eq!(rc, 0, "setsockopt");
            }
        }
        let mut transport = NiTransport::wrap(client);
        let mut cancel = transport.cancel_handle().unwrap().expect("a classic transport can cancel");

        let (first_tx, first_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut functions = Vec::new();
            loop {
                let mut len = [0u8; 4];
                if peer.read_exact(&mut len).is_err() {
                    return functions;
                }
                let mut frame = vec![0u8; u32::from_be_bytes(len) as usize];
                if peer.read_exact(&mut frame).is_err() {
                    return functions;
                }
                functions.push(frame[1]);
                if functions.len() == 1 {
                    let _ = first_tx.send(());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        let done = Arc::new(AtomicBool::new(false));
        let writer_done = done.clone();
        let writer = std::thread::spawn(move || {
            // Thirty fragments: with the small buffers above the writer still
            // releases the frame lock between every pair of them, and the run
            // stays in seconds (three hundred took minutes through small buffers).
            let payload = vec![0x41u8; erpl_proto_wire::appc::MAX_FRAGMENT_BYTES * 30];
            let mut sent = 0;
            transport.send_record_counted(&payload, &mut sent).unwrap();
            writer_done.store(true, Ordering::SeqCst);
            transport
        });
        // From the first fragment on the wire until the last: the request is
        // being written. (Before it starts, the connection's own `call_active`
        // keeps a cancel out; this is the transport's half.)
        first_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut refused = 0usize;
        let mut sent = false;
        while !done.load(Ordering::SeqCst) {
            match cancel.try_cancel_in_flight().unwrap() {
                CancelOutcome::Busy => refused += 1,
                CancelOutcome::Sent => {
                    // Only possible once the writer has lowered its flag; the
                    // peer's frame order below is the proof.
                    sent = true;
                    break;
                }
                CancelOutcome::Idle => unreachable!("a transport's own handle is always active"),
            }
        }
        let transport = writer.join().unwrap();
        assert!(refused > 0, "no cancel was attempted during the write");
        if !sent {
            // With the request out, the cancel goes, after it.
            assert_eq!(cancel.try_cancel_in_flight().unwrap(), CancelOutcome::Sent);
        }
        drop(transport);
        drop(cancel);
        let functions = reader.join().unwrap();
        let first_cancel = functions.iter().position(|&f| f == 0xd5).expect("the cancel arrived");
        assert_eq!(first_cancel, functions.len() - 1, "the cancel came before the request ended: {functions:02x?}");
    }
}

/// Crew review of the Windows abort fix (#94), F1: the abort wake, the
/// timeout deadline and fragmented frames, each in both read modes -- one
/// wait, as on Unix, and the sliced wait Windows uses -- against a silent
/// local peer, so they run on every platform. The "Windows model" cases set
/// only the abort flag, with no shutdown, which is all a Windows reader sees.
#[cfg(test)]
mod abort_wake_tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::Ordering;
    use std::time::Instant;

    /// The platform's own read mode, and the sliced one. On Windows the two
    /// are the same: one unsliced wait there cannot see an abort at all --
    /// the shutdown never reaches it, which is what slicing is for -- so it
    /// is not a mode Windows ever runs.
    fn modes() -> Vec<Option<Duration>> {
        let mut modes = vec![default_abort_slice(), Some(ABORT_SLICE)];
        modes.dedup();
        modes
    }

    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (peer, _) = listener.accept().unwrap();
        (client, peer)
    }

    fn transport(stream: TcpStream, slice: Option<Duration>) -> NiTransport {
        let mut t = NiTransport::from_stream_for_test(stream);
        t.abort_slice = slice;
        t
    }

    /// Runs `recv_frame` on another thread, so a read the abort does not
    /// reach fails the test instead of hanging it.
    fn recv_on_thread(mut t: NiTransport) -> std::sync::mpsc::Receiver<(Result<Vec<u8>>, Instant)> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let r = t.recv_frame("test");
            let _ = tx.send((r, Instant::now()));
        });
        rx
    }

    #[test]
    fn an_abort_from_another_thread_ends_the_read_within_a_second() {
        for slice in modes() {
            let (client, _peer) = pair();
            client.set_read_timeout(None).unwrap();
            let t = transport(client, slice);
            let handle = t.cancel_handle().unwrap().unwrap();
            let rx = recv_on_thread(t);
            std::thread::sleep(Duration::from_millis(200));
            let aborted_at = Instant::now();
            handle.abort().unwrap();
            let (r, done) = rx.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_| panic!("{slice:?}: the abort did not wake the read"));
            assert!(matches!(r, Err(Error::ConnectionClosed { .. })), "{slice:?}: {r:?}");
            assert!(done - aborted_at < Duration::from_secs(1), "{slice:?}: woken after {:?}", done - aborted_at);
        }
    }

    /// What a Windows reader sees of an abort: the flag, and no shutdown.
    #[test]
    fn windows_model_the_flag_alone_ends_a_sliced_read() {
        let (client, _peer) = pair();
        client.set_read_timeout(None).unwrap();
        let t = transport(client, Some(ABORT_SLICE));
        let flag = t.aborted.clone();
        let rx = recv_on_thread(t);
        std::thread::sleep(Duration::from_millis(200));
        let set_at = Instant::now();
        flag.store(true, Ordering::SeqCst);
        let (r, done) = rx.recv_timeout(Duration::from_secs(3)).expect("the flag did not end the sliced read");
        assert!(matches!(r, Err(Error::ConnectionClosed { .. })), "{r:?}");
        assert!(done - set_at < Duration::from_secs(1), "ended after {:?}", done - set_at);
    }

    /// A finite timeout keeps its deadline: not a slice late, and the
    /// configured value is back on the socket afterwards.
    #[test]
    fn a_600_ms_read_timeout_ends_between_600_and_900_ms() {
        for slice in modes() {
            let (client, _peer) = pair();
            let configured = Duration::from_millis(600);
            client.set_read_timeout(Some(configured)).unwrap();
            let mut t = transport(client, slice);
            let started = Instant::now();
            let r = t.recv_frame("test");
            let took = started.elapsed();
            match r {
                Err(Error::Io(e)) => assert!(
                    matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock),
                    "{slice:?}: {e:?}"
                ),
                other => panic!("{slice:?}: expected a timeout, got {other:?}"),
            }
            assert!(took >= configured && took < Duration::from_millis(900), "{slice:?}: took {took:?}");
            assert_eq!(t.stream.read_timeout().unwrap(), Some(configured), "{slice:?}: timeout not restored");
        }
    }

    /// A frame that arrives in two halves 400 ms apart -- longer than a slice
    /// -- is read whole.
    #[test]
    fn a_frame_written_in_two_halves_decodes() {
        for slice in modes() {
            let (client, mut peer) = pair();
            client.set_read_timeout(None).unwrap();
            let t = transport(client, slice);
            let payload: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
            let mut framed = Vec::new();
            encode_frame(&payload, &mut framed);
            let rx = recv_on_thread(t);
            let half = framed.len() / 2;
            peer.write_all(&framed[..half]).unwrap();
            std::thread::sleep(Duration::from_millis(400));
            peer.write_all(&framed[half..]).unwrap();
            let (r, _) = rx.recv_timeout(Duration::from_secs(3)).unwrap_or_else(|_| panic!("{slice:?}: no frame"));
            assert_eq!(r.unwrap_or_else(|e| panic!("{slice:?}: {e}")), payload, "{slice:?}");
        }
    }
}
