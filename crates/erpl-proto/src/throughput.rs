//! Cumulative per-connection counters, as SAP's `RFC_THROUGHPUT_HANDLE`.
//!
//! A [`Throughput`] is attached to one or more open connections, accumulates
//! counts and elapsed times for the calls made on them, and is read or reset by
//! the caller. Despite the name it computes no rates: `calls / total_time` is
//! the caller's arithmetic, exactly as with the reference library.
//!
//! # What is and is not here
//!
//! SAP's C API exposes ten metrics; its own Python binding exposes seven. Of
//! the three it leaves out, `networkWritingTime` is measured here as
//! [`ThroughputStats::network_write`], because the seam is the one the byte
//! counts already use.
//!
//! The other two are **not** offered, for different reasons.
//!
//! `serverTime` is a value ABAP reports — the SDK documents it as "measured at
//! the backend by the partner and transmitted in the RFC data payload" — and
//! the field carrying it is not identified in `docs/spec/`. Nobody can time it
//! locally.
//!
//! `networkReadingTime` cannot honestly be reproduced, which is subtler and
//! matters more. The read that collects a reply blocks for the *whole* round
//! trip: the request crossing the wire, ABAP executing, and the answer coming
//! back. The reference library can subtract the middle part because the backend
//! reports it; without that field we cannot, so the interval we can measure is
//! network read **plus server execution**. That is a different quantity, so it
//! carries a different name — [`ThroughputStats::reply_wait`] — rather than
//! being passed off as SAP's metric. A number under a borrowed name is worse
//! than no number.
//!
//! # What the byte counts mean
//!
//! **RFC_PRO payload bytes, not what the socket carried.** Framing and any SNC
//! wrapper are transport overhead, and a count that changed when security was
//! switched on would not be comparable across connections. This also happens
//! to be what the reference counts: on an identical call its `receivedBytes`
//! matches ours exactly.
//!
//! **A send is counted by what actually reached the wire.** The transport
//! reports its progress even when the call then fails, so a payload split into
//! fragments (spec APPC-6) that breaks partway counts the fragments that got
//! through. A record torn mid-write counts for nothing, which is right: it
//! never arrived.
//!
//! # Resolution
//!
//! Times accumulate in **nanoseconds**. The reference library times in
//! nanoseconds too but truncates to milliseconds at its API boundary, which is
//! why its `serializationTime` reads `0` for any ordinary call. The PyRFC
//! binding reproduces that truncation for compatibility; this type does not,
//! because a number that is always zero is not worth reporting.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// A snapshot of a [`Throughput`]'s counters.
///
/// Taken field by field rather than atomically: the reference library has no
/// snapshot call either, and a set of ten separate getters on a live
/// multi-threaded server is a torn read there too. Anything needing a coherent
/// set should read it while nothing else is calling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ThroughputStats {
    /// Calls made on every attached connection.
    ///
    /// Metadata lookups count, because they are themselves RFC calls — the
    /// reference behaves the same way, and two `invoke`s on a cold cache
    /// report considerably more than two.
    pub calls: u64,
    /// Bytes of RFC_PRO payload written, excluding NI framing and the APPC
    /// header.
    pub sent_bytes: u64,
    /// Bytes of RFC_PRO payload read, on the same basis.
    pub received_bytes: u64,
    /// Whole call, from the public entry point to its return.
    pub total: Duration,
    /// Turning values into bytes, excluding any I/O.
    pub serialization: Duration,
    /// Turning bytes back into values, excluding any I/O.
    pub deserialization: Duration,
    /// Inside the socket write.
    pub network_write: Duration,
    /// From the request being written to the last byte of the reply arriving.
    ///
    /// **Not** SAP's `networkReadingTime`, and deliberately not named for it:
    /// this interval contains the server's execution time as well as the wire
    /// time, because the read blocks for both and nothing tells us where one
    /// ends. Useful as an upper bound on network cost, misleading if read as
    /// the network cost itself.
    pub reply_wait: Duration,
    /// Time spent in a server's own handler.
    ///
    /// Always zero for a client, as in the reference: there the function module
    /// is ABAP, and its time is part of the round trip rather than something
    /// this side spends.
    pub application: Duration,
}

/// The counters themselves.
///
/// Cheap to share: every field is an atomic, so an attached connection updates
/// it without locking and a reader never blocks behind a call in flight. That
/// matters most in the Python binding, where the connection itself is behind a
/// mutex held for the whole of a call.
#[derive(Debug, Default)]
pub struct Throughput {
    calls: AtomicU64,
    sent_bytes: AtomicU64,
    received_bytes: AtomicU64,
    total_ns: AtomicU64,
    serialization_ns: AtomicU64,
    deserialization_ns: AtomicU64,
    network_write_ns: AtomicU64,
    reply_wait_ns: AtomicU64,
    application_ns: AtomicU64,
}

impl Throughput {
    /// A new set of counters, attached to nothing.
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Everything collected so far.
    pub fn stats(&self) -> ThroughputStats {
        let ns = |v: &AtomicU64| Duration::from_nanos(v.load(Ordering::Relaxed));
        ThroughputStats {
            calls: self.calls.load(Ordering::Relaxed),
            sent_bytes: self.sent_bytes.load(Ordering::Relaxed),
            received_bytes: self.received_bytes.load(Ordering::Relaxed),
            total: ns(&self.total_ns),
            serialization: ns(&self.serialization_ns),
            deserialization: ns(&self.deserialization_ns),
            network_write: ns(&self.network_write_ns),
            reply_wait: ns(&self.reply_wait_ns),
            application: ns(&self.application_ns),
        }
    }

    /// Zeroes every counter, leaving the object attached wherever it is.
    ///
    /// Reset is not detach — the reference draws the same distinction, and a
    /// caller sampling a rate relies on it.
    pub fn reset(&self) {
        for counter in [
            &self.calls,
            &self.sent_bytes,
            &self.received_bytes,
            &self.total_ns,
            &self.serialization_ns,
            &self.deserialization_ns,
            &self.network_write_ns,
            &self.reply_wait_ns,
            &self.application_ns,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_call(&self) {
        self.calls.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_sent(&self, bytes: usize) {
        self.sent_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_received(&self, bytes: usize) {
        self.received_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn add_total(&self, d: Duration) {
        add(&self.total_ns, d);
    }
    pub(crate) fn add_serialization(&self, d: Duration) {
        add(&self.serialization_ns, d);
    }
    pub(crate) fn add_deserialization(&self, d: Duration) {
        add(&self.deserialization_ns, d);
    }
    pub(crate) fn add_network_write(&self, d: Duration) {
        add(&self.network_write_ns, d);
    }
    pub(crate) fn add_reply_wait(&self, d: Duration) {
        add(&self.reply_wait_ns, d);
    }
    pub(crate) fn add_application(&self, d: Duration) {
        add(&self.application_ns, d);
    }
}

/// Saturating, because a counter that wrapped would report a wildly wrong
/// small number rather than an obviously stuck one. Reaching `u64::MAX`
/// nanoseconds takes 584 years, so this is belt-and-braces.
fn add(counter: &AtomicU64, d: Duration) {
    let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_add(ns))
    });
}

/// Clock reads taken for measurement on *this thread*, counted so a test can
/// assert that an unmonitored connection takes none.
///
/// "Costs nothing when unattached" is the claim that justifies instrumenting
/// the call path at all, and a wall-clock benchmark is a flaky way to check it.
/// Counting the timestamps is exact: zero reads means zero cost, whatever the
/// machine is doing.
///
/// Thread-local rather than global because the test harness runs tests in
/// parallel, and a shared counter would report every other test's timestamps
/// as this one's — which it did, on the first run.
#[cfg(test)]
thread_local! {
    pub(crate) static CLOCK_READS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Clock reads taken on this thread so far.
#[cfg(test)]
pub(crate) fn clock_reads() -> u64 {
    CLOCK_READS.with(|c| c.get())
}

/// One timestamp, and the only place this module reads a clock.
#[inline]
pub(crate) fn now() -> std::time::Instant {
    #[cfg(test)]
    CLOCK_READS.with(|c| c.set(c.get() + 1));
    std::time::Instant::now()
}

/// Times a block and adds the elapsed time to a counter, if one is attached.
///
/// The `Option` check comes first so an unmonitored connection never reads the
/// clock at all — the reference library keeps a whole no-op subclass for the
/// same reason. Shaped as "check, then measure" rather than "measure, then
/// conditionally store" on purpose: the cost being avoided is the clock read,
/// not the addition.
///
/// **A span must never wrap a region that can perform I/O.** Encoding a
/// parameter may need a DDIC lookup, which is itself an RFC call on this
/// connection; timing it as serialization would charge one exchange's network
/// time to another's CPU time, and count it twice.
macro_rules! timed {
    ($slot:expr, $add:ident, $body:expr) => {{
        match $slot.as_ref() {
            None => $body,
            Some(throughput) => {
                let started = $crate::throughput::now();
                let out = $body;
                throughput.$add(started.elapsed());
                out
            }
        }
    }};
}
pub(crate) use timed;

/// Records an exchange's total duration however the exchange ends.
///
/// The decode path has several early returns — a basXML reply, an ABAP
/// exception, a `?` on a wire error — and a total recorded at one of them
/// would silently omit the others. Recording on drop covers every exit,
/// including the failing ones, which is what the reference does: a call that
/// errors still took time and still counted.
///
/// Only the outermost exchange records. A metadata lookup nested inside
/// another call's decode is a call in its own right, but its duration is
/// already inside the outer total, and adding it again would make the parts
/// exceed the whole.
pub(crate) struct TotalGuard {
    throughput: Option<Arc<Throughput>>,
    started: std::time::Instant,
}

impl TotalGuard {
    /// `None` unless there are counters *and* this is the outermost exchange.
    pub(crate) fn new(throughput: &Option<Arc<Throughput>>, outermost: bool) -> Option<Self> {
        let throughput = throughput.as_ref()?;
        if !outermost {
            return None;
        }
        Some(Self { throughput: Some(throughput.clone()), started: now() })
    }
}

impl Drop for TotalGuard {
    fn drop(&mut self) {
        if let Some(t) = self.throughput.take() {
            t.add_total(self.started.elapsed());
        }
    }
}
