//! Pool behaviour that does not need a live SAP system.
//!
//! The live tests in `live_server.rs` prove the pool serves real calls. These
//! prove the things a real gateway will not do on demand: refuse to be there at
//! all, and disappear mid-session.

use erpl_proto::{CallHandler, InboundCall, Outcome, ServerParams, ServerPool};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn params(port: u16) -> ServerParams {
    ServerParams {
        gwhost: "127.0.0.1".into(),
        gwserv: port.to_string(),
        program_id: "POOLTEST".into(),
        host: "pool-test".into(),
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_millis(200),
        // Acceptance is silence, so this is how long each registration waits
        // before believing it. Short, because the fake gateway below never
        // refuses and the test should not pay for the real default.
        registration_timeout: Duration::from_millis(100),
    }
}

struct Never;
impl CallHandler for Never {
    fn handle(&self, _call: &InboundCall) -> Outcome {
        Outcome::ack()
    }
}

/// A gateway that is not listening is reported, not waited for.
///
/// The failure mode this guards against is a pool that treats "cannot connect"
/// the same as "not registered yet" and retries forever: the program then comes
/// up, logs nothing, and serves nothing, and the first sign of trouble is a
/// caller's timeout rather than a startup error.
#[test]
fn an_unreachable_gateway_is_reported_at_startup() {
    // Bind and immediately drop, so the port is almost certainly free and
    // certainly nothing is accepting on it.
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("addr").port()
    };

    let result = ServerPool::start(&params(port), 2, Arc::new(Never));
    let error = result.err().expect("an unreachable gateway must not look started");
    let text = error.to_string();
    assert!(
        text.contains("refused") || text.contains("connect") || text.contains("os error"),
        "the error should say the gateway could not be reached, but said: {text}"
    );
}

/// Plays a gateway well enough for a registration to complete.
///
/// The handshake is: the server sends a 64-byte routing frame, the gateway
/// answers with one frame, the server sends the 512-byte attach block and then
/// the bare `0xd1` record, and the gateway says nothing at all — silence being
/// how a gateway accepts (spec SRV-2).
fn accept_one_registration(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().expect("accept");
    stream.set_read_timeout(Some(Duration::from_secs(5))).expect("timeout");

    // The routing frame, as one NI frame: 4-byte length then payload.
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).expect("routing frame length");
    let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut frame).expect("routing frame");

    // The gateway's answer is a frame of the same shape.
    let reply = [0u8; 64];
    stream.write_all(&(reply.len() as u32).to_be_bytes()).expect("reply length");
    stream.write_all(&reply).expect("reply");

    for what in ["attach block", "register record"] {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length).unwrap_or_else(|e| panic!("{what} length: {e}"));
        let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut body).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    stream
}

/// A slot that loses its connection registers again.
///
/// A gateway restart drops every registration at once, and nothing on the SAP
/// side re-establishes them. A pool that did not reconnect would need the whole
/// program restarted — which, for a server whose entire job is to be reachable,
/// turns a blip into an outage. Proving it needs a gateway that can be made to
/// vanish on cue, so this one is ours.
#[test]
fn a_slot_re_registers_after_the_gateway_drops_it() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let registrations = Arc::new(AtomicUsize::new(0));

    let counted = Arc::clone(&registrations);
    let gateway = std::thread::spawn(move || {
        // First registration. Held past the silence window, or `register`
        // would see the close as part of the handshake and fail there instead
        // of succeeding and then losing the connection, which is the case
        // under test.
        let first = accept_one_registration(&listener);
        counted.fetch_add(1, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(400));
        drop(first);

        // The slot should come back on its own.
        let second = accept_one_registration(&listener);
        counted.fetch_add(1, Ordering::SeqCst);
        // Hold it open so the pool has something to shut down cleanly.
        std::thread::sleep(Duration::from_millis(500));
        drop(second);
    });

    let pool = ServerPool::start(&params(port), 1, Arc::new(Never))
        .expect("the fake gateway accepts");

    gateway.join().expect("the gateway thread");
    assert_eq!(
        registrations.load(Ordering::SeqCst),
        2,
        "the slot did not register again after its connection was dropped"
    );
    pool.shutdown();
}
