//! Message-server logon: load balancing across application servers.
//!
//! See `docs/spec/10-message-server.md`.
//!
//! Instead of naming an application server, a client names the message server
//! and a logon group. The message server picks a server from that group and
//! returns its host and dispatcher port; the client then connects there as
//! usual. This is how production landscapes spread sessions across instances,
//! and how a client survives one instance being down.

use crate::client::{Connection, ConnectionParams};
use crate::error::{Error, Result};
use erpl_proto_wire::ms_templates::{MS_FRAME_0, MS_FRAME_1, MS_GROUP_REQUEST};
use erpl_proto_wire::ni::{encode_frame, NiDecoder};
use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Offset of the logon group's length prefix within the group request.
const GROUP_LENGTH_OFFSET: usize = 156;
/// Offset of the group name itself.
const GROUP_OFFSET: usize = 158;
/// Width of the group field, NUL-padded.
const GROUP_WIDTH: usize = 10;

/// Where the eyecatcher must appear for a frame to be a message-server frame.
const EYECATCHER: &[u8] = b"**MESSAGE**\0";

/// An application server the message server nominated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppServer {
    pub host: String,
    /// The dispatcher port, `32NN`.
    pub dispatcher_port: u16,
}

impl AppServer {
    /// System number implied by the dispatcher port.
    ///
    /// The message server reports the dispatcher port (`32NN`), while an RFC
    /// client needs the gateway (`33NN`), so the system number is what carries
    /// between them.
    pub fn sysnr(&self) -> String {
        format!("{:02}", self.dispatcher_port.saturating_sub(3200))
    }
}

/// Asks a message server which application server serves a logon group.
pub fn resolve(
    mshost: &str,
    msserv: &str,
    group: &str,
    timeout: Duration,
) -> Result<AppServer> {
    let addr = format!("{mshost}:{msserv}");
    let target = addr
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, format!("cannot resolve {addr}"))
        })?;

    let mut stream = TcpStream::connect_timeout(&target, timeout)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    let mut decoder = NiDecoder::new();

    // The two handshake frames are replayed verbatim; nothing in them depends
    // on the request.
    for template in [&MS_FRAME_0[..], &MS_FRAME_1[..]] {
        send(&mut stream, template)?;
        recv(&mut stream, &mut decoder)?;
    }

    send(&mut stream, &group_request(group)?)?;
    let response = recv(&mut stream, &mut decoder)?;
    parse_group_response(&response)
}

/// Builds the group request, substituting the logon group.
fn group_request(group: &str) -> Result<Vec<u8>> {
    if group.len() > GROUP_WIDTH {
        return Err(Error::UnexpectedRecord {
            during: "message server",
            got: format!("logon group {group:?} exceeds {GROUP_WIDTH} characters"),
        });
    }
    let mut frame = MS_GROUP_REQUEST.to_vec();
    // The field is a fixed NUL-padded width with its own length prefix, so
    // both are written rather than assuming the recorded value fits.
    frame[GROUP_LENGTH_OFFSET..GROUP_LENGTH_OFFSET + 2]
        .copy_from_slice(&(GROUP_WIDTH as u16).to_be_bytes());
    let slot = &mut frame[GROUP_OFFSET..GROUP_OFFSET + GROUP_WIDTH];
    slot.fill(0);
    slot[..group.len()].copy_from_slice(group.as_bytes());
    Ok(frame)
}

/// Extracts the nominated server from a group response.
///
/// The response ends with the dispatcher port, a two-byte host-name length and
/// the name. Reading backwards from the end is deliberate: the fields before
/// it vary in ways not fully characterised, and the tail is stable.
fn parse_group_response(frame: &[u8]) -> Result<AppServer> {
    if !frame.starts_with(EYECATCHER) {
        return Err(Error::UnexpectedRecord {
            during: "message server",
            got: "response without the **MESSAGE** eyecatcher".into(),
        });
    }

    // Scan for a plausible `port, length, name` tail.
    for start in (0..frame.len().saturating_sub(4)).rev() {
        let length = u16::from_be_bytes([frame[start + 2], frame[start + 3]]) as usize;
        if length == 0 || length > 64 || start + 4 + length > frame.len() {
            continue;
        }
        let port = u16::from_be_bytes([frame[start], frame[start + 1]]);
        // Dispatcher ports are 32NN.
        if !(3200..3300).contains(&port) {
            continue;
        }
        let name = &frame[start + 4..start + 4 + length];
        let host = String::from_utf8_lossy(name).trim().to_string();
        if host.is_empty() || !host.chars().all(|c| c.is_ascii_graphic()) {
            continue;
        }
        return Ok(AppServer {
            host,
            dispatcher_port: port,
        });
    }

    Err(Error::UnexpectedRecord {
        during: "message server",
        got: "response contained no application server".into(),
    })
}

fn send(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    let mut framed = Vec::with_capacity(payload.len() + 4);
    encode_frame(payload, &mut framed);
    stream.write_all(&framed)?;
    Ok(())
}

fn recv(stream: &mut TcpStream, decoder: &mut NiDecoder) -> Result<Vec<u8>> {
    loop {
        if let Some(frame) = decoder.next_frame()? {
            return Ok(frame.to_vec());
        }
        let mut buf = [0u8; 8192];
        let n = crate::transport::read_retrying(stream, &mut buf)?;
        if n == 0 {
            return Err(Error::ConnectionClosed {
                during: "message server",
            });
        }
        decoder.push(&buf[..n]);
    }
}

impl Connection {
    /// Opens a connection through a message server.
    ///
    /// `params.host` is ignored; the application server is chosen by the
    /// message server. `host_override` replaces the hostname it returns, which
    /// is needed when that name is not resolvable from the client — a very
    /// common situation with containerised or NAT'd systems, where the server
    /// reports its internal name.
    pub fn open_load_balanced(
        params: &ConnectionParams,
        mshost: &str,
        msserv: &str,
        group: &str,
        host_override: Option<&str>,
    ) -> Result<Self> {
        let server = resolve(mshost, msserv, group, params.connect_timeout)?;
        let mut resolved = params.clone();
        resolved.host = host_override.unwrap_or(&server.host).to_string();
        resolved.sysnr = server.sysnr();
        // The message server named a dispatcher; the gateway port follows from
        // the system number, so any explicit port would be wrong here.
        resolved.port = None;
        Connection::open(&resolved)
    }
}
