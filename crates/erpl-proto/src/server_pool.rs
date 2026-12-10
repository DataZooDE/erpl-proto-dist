//! Serving calls continuously, on one registration or several.
//!
//! [`RegisteredServer`] answers one call. That is the protocol unit, but it is
//! not how a server runs: a program that registers a PROGRAM_ID stays attached
//! and answers whatever arrives, for as long as it is up. This module is that
//! loop, and the pool of them that a busy destination needs.
//!
//! # Why more than one registration
//!
//! A registration serves **one call at a time**. Between the `0xcf`
//! announcement and the re-arm record (spec SRV-9) it is busy, and a second
//! `CALL FUNCTION` arriving in that window is not queued -- the gateway has
//! nowhere to put it and the caller gets `CM_ALLOCATE_FAILURE_RETRY`, which
//! surfaces in ABAP as the destination being stuck rather than as anything
//! about load. The fix is not a faster handler but *more registrations*: the
//! reference implementation exposes this as `reg_count`, and `erpl-rev` runs
//! five.
//!
//! Each registration is an independent TCP connection with its own thread, so
//! the pool is genuinely concurrent and a slow call blocks only its own slot.

use crate::error::{Error, Result};
use crate::server::{RegisteredServer, ServerFailure, ServerParams};
use erpl_proto_wire::arfc::TableInput;
use erpl_proto_wire::server::InboundCall;
use erpl_proto_wire::types::RfcValue;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// How long a slot waits before trying to register again.
///
/// Short enough that a gateway restart is invisible to the next caller, long
/// enough that a permanently refused program ID does not spin.
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// What a handler decided about a call.
///
/// Answering and refusing are different records on the wire (spec SRV-5 vs
/// SRV-8), and ABAP tells them apart -- a refusal sets the caller's `sy-subrc`
/// from its `EXCEPTIONS` list where an answer leaves it zero. Returning a
/// `Result` instead would have collapsed the two, so the distinction is in the
/// type.
pub enum Outcome {
    /// Answer with these exports, and these table parameters.
    Reply {
        exports: Vec<(String, RfcValue)>,
        tables: Vec<TableInput>,
    },
    /// Refuse, as an ABAP exception or a message.
    Fail(ServerFailure),
}

impl Outcome {
    /// Answers with exports and no tables, which is the common case.
    pub fn reply(exports: Vec<(String, RfcValue)>) -> Self {
        Outcome::Reply {
            exports,
            tables: Vec::new(),
        }
    }

    /// Answers a function that has no exports, such as `RFC_PING`.
    ///
    /// A complete answer, not a truncated one -- see [`RegisteredServer::respond`].
    pub fn ack() -> Self {
        Outcome::reply(Vec::new())
    }
}

/// Handles inbound calls.
///
/// `Sync` because one handler is shared by every registration in a pool, and
/// `&self` rather than `&mut self` because those threads call it concurrently:
/// a handler that needs mutable state owns its own lock, which keeps the
/// locking where the state is rather than serialising the whole pool.
pub trait CallHandler: Send + Sync {
    fn handle(&self, call: &InboundCall) -> Outcome;
}

impl<F> CallHandler for F
where
    F: Fn(&InboundCall) -> Outcome + Send + Sync,
{
    fn handle(&self, call: &InboundCall) -> Outcome {
        self(call)
    }
}

/// Routes calls to a handler per function name.
///
/// A registration receives whatever the destination is asked for, so a server
/// hosting several functions has to switch on the name. Doing it here rather
/// than in each handler means an unknown function is refused the same way every
/// time -- and refused rather than silently answered empty, which ABAP would
/// read as a successful call that set nothing.
#[derive(Default)]
pub struct Dispatcher {
    routes: HashMap<String, Box<dyn CallHandler>>,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a handler for one function name.
    ///
    /// Names are upper-cased: ABAP sends them as declared in the interface, and
    /// a lower-case registration would silently never match.
    pub fn on(mut self, function: &str, handler: impl CallHandler + 'static) -> Self {
        self.routes
            .insert(function.to_ascii_uppercase(), Box::new(handler));
        self
    }

    /// The function names this dispatcher answers.
    pub fn functions(&self) -> impl Iterator<Item = &str> {
        self.routes.keys().map(String::as_str)
    }
}

impl CallHandler for Dispatcher {
    fn handle(&self, call: &InboundCall) -> Outcome {
        match self.routes.get(&call.function.to_ascii_uppercase()) {
            Some(handler) => handler.handle(call),
            // SYSTEM_FAILURE with a name in it. The alternative -- an empty
            // successful reply -- leaves the caller with sy-subrc 0 and initial
            // variables, which looks like the server working and the data being
            // empty.
            None => Outcome::Fail(ServerFailure::message(
                "SR",
                "023",
                vec![format!("{} is not served here", call.function)],
            )),
        }
    }
}

/// Answers calls on a single registration until told to stop.
///
/// Returns when `running` goes false, or when the connection ends. A handler
/// that panics would poison the whole pool, so it is not caught here: the
/// panic propagates and that registration's thread dies, which
/// [`ServerPool::start`] then re-registers.
pub fn serve(
    server: &mut RegisteredServer,
    handler: &dyn CallHandler,
    running: &AtomicBool,
    served: &AtomicUsize,
) -> Result<()> {
    serve_measured(server, handler, running, served, None)
}

/// [`serve`], accumulating handler time into `throughput` if one is given.
///
/// This is where `applicationTime` comes from, and it is the only place it can
/// honestly be taken: the boundary either side of `handler.handle` is exactly
/// "time this process spent being the function module". Timing `accept` to
/// `respond` instead would fold in the wait for work to arrive, which is not
/// application time by any reading.
///
/// The reference measures the same span for the same reason, and reports zero
/// on a client — where the function module is ABAP and its time is part of the
/// round trip rather than something this side spends.
pub fn serve_measured(
    server: &mut RegisteredServer,
    handler: &dyn CallHandler,
    running: &AtomicBool,
    served: &AtomicUsize,
    throughput: Option<std::sync::Arc<crate::throughput::Throughput>>,
) -> Result<()> {
    while running.load(Ordering::Relaxed) {
        // An idle wait that expires is the normal state of a registration,
        // not a failure: nothing has called yet. Looping re-checks `running`,
        // so the idle wait doubles as the shutdown granularity. It bounds only
        // the wait for a call to *begin*: one that has begun is read under its
        // own, longer timeout, or a request pausing between records for
        // longer than the idle wait was abandoned half read.
        let idle = server.idle_wait();
        let call = match server.accept_within(Some(idle), idle.max(crate::server::CALL_IO_TIMEOUT)) {
            Ok(Some(call)) => call,
            Ok(None) => continue,
            Err(e) => return Err(e),
        };

        let outcome = crate::throughput::timed!(throughput, add_application, handler.handle(&call));
        match outcome {
            Outcome::Reply { exports, tables } => {
                let borrowed: Vec<(&str, RfcValue)> = exports
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.clone()))
                    .collect();
                server.respond_with_tables(&call, &borrowed, &tables)?;
            }
            Outcome::Fail(failure) => server.raise(&call, &failure)?,
        }
        served.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// A set of registrations under one program ID, each serving concurrently.
pub struct ServerPool {
    threads: Vec<JoinHandle<()>>,
    running: Arc<AtomicBool>,
    served: Arc<AtomicUsize>,
    program_id: String,
}

impl ServerPool {
    /// Registers `count` times and starts serving.
    ///
    /// Returns only once **every** slot has registered. That matters more than
    /// it sounds: registration waits out a refusal window (see
    /// [`ServerParams::registration_timeout`]), so a pool that returned after
    /// the first slot would report itself started while the rest were still
    /// silent, and calls arriving in that gap get `communication_failure` from
    /// a destination that looks up. Waiting makes "started" mean what a caller
    /// reads it to mean.
    ///
    /// A registration that is *refused* is returned as an error rather than
    /// retried, because a refusal is policy (spec SRV-3) and will not resolve
    /// by trying again. Everything else -- a gateway that is down, a network
    /// blip -- is retried by the slot itself.
    pub fn start(
        params: &ServerParams,
        count: usize,
        handler: Arc<dyn CallHandler>,
    ) -> Result<Self> {
        let count = count.max(1);
        let running = Arc::new(AtomicBool::new(true));
        let served = Arc::new(AtomicUsize::new(0));
        let (report, registrations) = std::sync::mpsc::channel();

        let mut threads = Vec::with_capacity(count);
        for _ in 0..count {
            let params = params.clone();
            let handler = Arc::clone(&handler);
            let running = Arc::clone(&running);
            let served = Arc::clone(&served);
            let report = report.clone();
            threads.push(std::thread::spawn(move || {
                let mut server = None;
                let mut first_attempt = Some(report);
                while running.load(Ordering::Relaxed) {
                    if server.is_none() {
                        let outcome = RegisteredServer::register(&params);
                        // Only the first attempt is reported; after that the
                        // slot is on its own and simply keeps trying.
                        let refused = matches!(outcome, Err(Error::RegistrationRefused { .. }));
                        let outcome = match first_attempt.take() {
                            // The first attempt's error belongs to the caller
                            // of `start`, reported as itself rather than
                            // relabelled: "connection closed by peer" is not a
                            // policy refusal, and calling it one would both
                            // mislead the reader and, here, stop the slot
                            // retrying something transient.
                            Some(report) => match outcome {
                                Ok(fresh) => {
                                    let _ = report.send(Ok(()));
                                    Ok(fresh)
                                }
                                Err(e) => {
                                    let _ = report.send(Err(e));
                                    if refused {
                                        return;
                                    }
                                    Err(())
                                }
                            },
                            None => outcome.map_err(|_| ()),
                        };
                        match outcome {
                            Ok(fresh) => server = Some(fresh),
                            Err(_) => {
                                // Retried rather than fatal: a gateway restart
                                // takes every slot down at once, and a pool that
                                // gave up would need the whole program restarted
                                // to come back -- exactly when nobody is watching.
                                std::thread::sleep(RETRY_DELAY);
                                continue;
                            }
                        }
                    }
                    let slot = server.as_mut().expect("just registered");
                    if serve(slot, handler.as_ref(), &running, &served).is_err() {
                        // The connection is gone. Drop it so the next pass
                        // registers again.
                        server = None;
                    }
                }
                // Dropping the slot detaches it (see `RegisteredServer`'s
                // Drop); nothing more to do here.
                drop(server);
            }));
        }
        // Our own clone, or the recv loop below would never see a disconnect.
        drop(report);

        let mut failure = None;
        for _ in 0..count {
            match registrations.recv() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    failure.get_or_insert(e);
                }
                // A slot panicked before reporting. Nothing useful to add.
                Err(_) => break,
            };
        }

        let pool = Self {
            threads,
            running,
            served,
            program_id: params.program_id.clone(),
        };
        if let Some(e) = failure {
            pool.shutdown();
            return Err(e);
        }
        Ok(pool)
    }

    /// How many calls the pool has answered.
    pub fn served(&self) -> usize {
        self.served.load(Ordering::Relaxed)
    }

    pub fn program_id(&self) -> &str {
        &self.program_id
    }

    /// Stops serving and waits for in-flight calls to finish.
    ///
    /// A slot notices the flag only between calls, so a call already running is
    /// answered rather than cut off -- which is the point: dropping a
    /// conversation mid-call gives ABAP a SYSTEM_FAILURE for work the server
    /// actually completed.
    pub fn shutdown(self) {
        self.running.store(false, Ordering::Relaxed);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}
