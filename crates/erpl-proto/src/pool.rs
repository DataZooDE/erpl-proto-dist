//! Connection pooling.
//!
//! An RFC logon is expensive — a TCP connect, a routing handshake, three APPC
//! records and an authentication round trip — so a workload that opens a
//! connection per call spends most of its time logging on. The pool amortises
//! that.
//!
//! Connections are handed out through a guard that returns them on drop, so a
//! caller cannot leak one by taking an early `?`.

use crate::client::{Connection, ConnectionParams};
use crate::error::Result;
use crate::meta_cache::MetaCache;
use erpl_proto_wire::types::RfcValue;
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Pool configuration.
#[derive(Debug, Clone)]
pub struct PoolOptions {
    /// Maximum live connections. Also caps concurrent ABAP work processes
    /// consumed on the server, which is a shared resource worth being careful
    /// with.
    pub max_size: usize,
    /// Connections opened up front.
    pub min_idle: usize,
    /// Longest a caller waits for a free connection before giving up.
    pub acquire_timeout: Duration,
    /// Idle connections older than this are closed rather than reused.
    ///
    /// SAP systems drop idle RFC connections on their own schedule, so a
    /// long-idle connection is a likely-dead connection.
    pub max_idle_lifetime: Duration,
    /// Verify an idle connection with `RFC_PING` before handing it out.
    ///
    /// `max_idle_lifetime` is a *guess* that a long-idle connection is dead;
    /// this is a check that a connection is alive. It costs one round trip per
    /// acquire, so it is off by default and worth turning on where a failed
    /// call is more expensive than a ping — a long-running consumer against a
    /// system that recycles work processes underneath it.
    pub check_on_acquire: bool,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            max_size: 8,
            min_idle: 0,
            check_on_acquire: false,
            acquire_timeout: Duration::from_secs(30),
            max_idle_lifetime: Duration::from_secs(300),
        }
    }
}

struct Idle {
    connection: Connection,
    returned_at: Instant,
}

struct Inner {
    idle: VecDeque<Idle>,
    /// Connections currently checked out plus those idle. Counted rather than
    /// derived from `idle.len()` so the cap holds while connections are out.
    live: usize,
}

/// A pool of authenticated connections.
///
/// Every connection the pool opens shares one [`MetaCache`]: a function
/// interface or DDIC structure fetched through one pooled connection is
/// already cached the next time a different one needs it, instead of every
/// connection paying its own describe round trip (`docs/plan-metadata-cache.md`).
pub struct Pool {
    params: ConnectionParams,
    options: PoolOptions,
    meta: MetaCache,
    inner: Mutex<Inner>,
    available: Condvar,
}

impl Pool {
    /// Takes the lock, recovering from poisoning.
    ///
    /// A panic in one caller must not make the whole pool unusable for every
    /// other caller; the guarded state is a queue and a counter, both of which
    /// remain consistent.
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Creates a pool, opening `min_idle` connections immediately so the first
    /// caller does not pay the logon cost.
    pub fn new(params: ConnectionParams, options: PoolOptions) -> Result<Arc<Self>> {
        let pool = Arc::new(Self {
            params,
            options,
            meta: MetaCache::new(),
            inner: Mutex::new(Inner {
                idle: VecDeque::new(),
                live: 0,
            }),
            available: Condvar::new(),
        });

        for _ in 0..pool.options.min_idle.min(pool.options.max_size) {
            let connection = Connection::open_with_cache(&pool.params, pool.meta.clone())?;
            let mut inner = pool.lock();
            inner.live += 1;
            inner.idle.push_back(Idle {
                connection,
                returned_at: Instant::now(),
            });
        }
        Ok(pool)
    }

    /// Takes a connection, opening one if the pool is below its cap and waiting
    /// if it is not.
    pub fn acquire(self: &Arc<Self>) -> Result<PooledConnection> {
        let deadline = Instant::now() + self.options.acquire_timeout;

        loop {
            let mut inner = self.lock();

            // Discard connections idle long enough that the server has probably
            // dropped them, rather than handing back a dead one.
            while let Some(idle) = inner.idle.front() {
                if idle.returned_at.elapsed() > self.options.max_idle_lifetime {
                    inner.idle.pop_front();
                    inner.live -= 1;
                } else {
                    break;
                }
            }

            if let Some(idle) = inner.idle.pop_front() {
                if !self.options.check_on_acquire {
                    return Ok(PooledConnection {
                        connection: Some(idle.connection),
                        pool: Arc::clone(self),
                    });
                }
                // Ping outside the lock: it is a round trip, and holding the
                // pool's lock across one would serialise every other caller
                // behind it.
                //
                // The slot stays *reserved* while pinging -- `live` is not
                // decremented. Releasing it first lets another caller see spare
                // capacity and open a connection, and if the ping then succeeds
                // the pool holds one more than `max_size` allows.
                drop(inner);
                let mut connection = idle.connection;
                // Bound the ping by the caller's remaining budget, not just the
                // connection's own io_timeout (L-1): a slow ping must not
                // overrun the acquire deadline. With none left, return the
                // connection to idle and time out rather than block on it.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let mut inner = self.lock();
                    inner.idle.push_back(Idle {
                        connection,
                        returned_at: Instant::now(),
                    });
                    drop(inner);
                    self.available.notify_one();
                    return Err(crate::Error::PoolTimeout {
                        waited: self.options.acquire_timeout,
                        max_size: self.options.max_size,
                    });
                }
                let _ = connection.set_io_timeout(remaining.min(self.params.io_timeout));
                match connection.invoke("RFC_PING", &[] as &[(&str, RfcValue)]) {
                    Ok(_) => {
                        // Restore the pool's normal io_timeout for the caller.
                        let _ = connection.set_io_timeout(self.params.io_timeout);
                        return Ok(PooledConnection {
                            connection: Some(connection),
                            pool: Arc::clone(self),
                        })
                    }
                    // A dead connection is dropped and the loop tries again,
                    // which either finds another idle one or opens a fresh one.
                    // The reservation is released here, once, for that retry.
                    Err(_) => {
                        let mut inner = self.lock();
                        inner.live -= 1;
                        drop(inner);
                        self.available.notify_one();
                        continue;
                    }
                }
            }

            if inner.live < self.options.max_size {
                // Reserve the slot before releasing the lock so concurrent
                // callers cannot together exceed max_size while connecting.
                inner.live += 1;
                drop(inner);

                // Bound the open (connect + logon round trips) by the caller's
                // remaining budget (L-1), not the connection's own timeouts.
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    let mut inner = self.lock();
                    inner.live -= 1;
                    drop(inner);
                    self.available.notify_one();
                    return Err(crate::Error::PoolTimeout {
                        waited: self.options.acquire_timeout,
                        max_size: self.options.max_size,
                    });
                }
                let mut params = self.params.clone();
                params.connect_timeout = params.connect_timeout.min(remaining);
                params.io_timeout = params.io_timeout.min(remaining);
                match Connection::open_with_cache(&params, self.meta.clone()) {
                    Ok(connection) => {
                        // The socket carries the shortened timeout; restore the
                        // pool's normal one before handing it to the caller.
                        let _ = connection.set_io_timeout(self.params.io_timeout);
                        return Ok(PooledConnection {
                            connection: Some(connection),
                            pool: Arc::clone(self),
                        })
                    }
                    Err(e) => {
                        // Release the reservation, or a failed logon would
                        // shrink the pool's capacity permanently.
                        let mut inner = self.lock();
                        inner.live -= 1;
                        self.available.notify_one();
                        return Err(e);
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(crate::Error::PoolTimeout {
                    waited: self.options.acquire_timeout,
                    max_size: self.options.max_size,
                });
            }
            // Poison-safe (M-1): this was the one lock acquisition that
            // unwrapped on poison, so a single panic under the pool lock
            // cascaded a panic into every parked acquirer -- defeating the
            // pool's own recover-from-poison policy used everywhere else.
            let (guard, _timeout) = self
                .available
                .wait_timeout(inner, remaining)
                .unwrap_or_else(|e| e.into_inner());
            drop(guard);
            // Do NOT return on timeout here (H-2): a wait can wake from a
            // `notify_one` and *also* report timed-out in the same call, and
            // returning would swallow that wakeup while a connection sits idle,
            // starving the next waiter its full timeout. Instead loop back and
            // re-check idle and capacity; the real deadline is enforced by the
            // `remaining.is_zero()` guard at the top of the loop.
        }
    }

    /// Connections currently idle in the pool.
    pub fn idle_count(&self) -> usize {
        self.lock().idle.len()
    }

    /// Connections live, whether idle or checked out.
    pub fn live_count(&self) -> usize {
        self.lock().live
    }

    /// The metadata cache shared by every connection this pool opens.
    pub fn meta_cache(&self) -> MetaCache {
        self.meta.clone()
    }

    fn give_back(&self, connection: Connection, reusable: bool) {
        let mut inner = self.lock();
        if reusable {
            inner.idle.push_back(Idle {
                connection,
                returned_at: Instant::now(),
            });
        } else {
            inner.live -= 1;
        }
        self.available.notify_one();
    }
}

/// A connection borrowed from a pool, returned on drop.
pub struct PooledConnection {
    connection: Option<Connection>,
    pool: Arc<Pool>,
}

impl PooledConnection {
    /// Discards this connection instead of returning it to the pool.
    ///
    /// Use after an error that may have desynchronised the conversation: a
    /// connection whose protocol state is unknown must not be reused, because
    /// the next caller would inherit the confusion.
    pub fn discard(mut self) {
        if let Some(connection) = self.connection.take() {
            drop(connection);
            self.pool.give_back_discarded();
        }
    }
}

impl Pool {
    fn give_back_discarded(&self) {
        let mut inner = self.lock();
        inner.live -= 1;
        self.available.notify_one();
    }
}

impl std::ops::Deref for PooledConnection {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.connection.as_ref().expect("connection taken")
    }
}

impl std::ops::DerefMut for PooledConnection {
    fn deref_mut(&mut self) -> &mut Connection {
        self.connection.as_mut().expect("connection taken")
    }
}

impl Drop for PooledConnection {
    fn drop(&mut self) {
        if let Some(connection) = self.connection.take() {
            self.pool.give_back(connection, true);
        }
    }
}
