//! WebSocket RFC (wsRFC) transport — the second transport alongside classic
//! CPI-C. See `docs/spec/18-wsrfc.md`.
//!
//! This drives the sans-IO WebSocket codec (`erpl_proto_wire::ws`) over a rustls
//! TLS stream: TLS connect, HTTP/1.1 upgrade to `/sap/bc/rfc`, then RFC_PRO
//! records (the *same* `ProReader`/`ProWriter` as classic) carried as binary
//! WebSocket messages. Everything above the record boundary is shared with the
//! classic client; only framing and TLS differ.
//!
//! Status: the transport is live-validated up to parsing the server's RFC_PRO
//! response. The in-band logon scheme for kernel 7.58 is unresolved (spec WS-9),
//! so a full authenticated call is not yet wired through `Connection`.

use std::io::Write;
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use erpl_proto_wire::ws::{self, Event, OpCode, Reassembler};

use crate::error::{Error, Result};

/// A TLS WebSocket carrying RFC_PRO records.
pub struct WsTransport {
    tls: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    reasm: Reassembler,
    /// Bytes read from the socket but not yet consumed by the reassembler.
    pending: Vec<u8>,
    /// Per-frame mask counter (RFC 6455 requires client frames to be masked;
    /// the key travels in the frame, so a rotating counter is sufficient).
    mask_ctr: u32,
    /// The versions the server negotiated in the upgrade (spec WS-2).
    pub rfcprot_vers: String,
    pub rfcser_vers: String,
}

/// Accepts any server certificate. The a4h trial presents a self-signed ICM
/// certificate; production use should verify against a trust root instead.
#[derive(Debug)]
struct AcceptAnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A client certificate identity for mutual-TLS (X.509 logon, spec WS-9).
struct ClientIdentity {
    cert_der: Vec<u8>,
    key_pkcs8_der: Vec<u8>,
}

fn io<E: std::fmt::Display>(e: E) -> Error {
    Error::Io(std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))
}

impl WsTransport {
    /// Opens a TLS WebSocket to `host:port` and upgrades at `path`
    /// (e.g. `/sap/bc/rfc?sap-apc-stateful=true`).
    pub fn connect(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        timeout: Duration,
    ) -> Result<Self> {
        Self::connect_auth(host, port, path, client, language, None, timeout)
    }

    /// As [`WsTransport::connect`], optionally sending HTTP Basic auth in the
    /// upgrade (spec WS-6). `basic_auth_b64` is `base64("user:pass")`.
    pub fn connect_auth(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        basic_auth_b64: Option<&str>,
        timeout: Duration,
    ) -> Result<Self> {
        Self::connect_inner(host, port, path, client, language, basic_auth_b64, None, false, timeout)
    }

    /// As [`WsTransport::connect`], but authenticating with an **X.509 client
    /// certificate** (mutual TLS) instead of a password (spec WS-9). The server
    /// maps the certificate's subject to a user (`USREXTID`/`SUSR_CERT_ASSIGN`),
    /// so the RFC_PRO logon record carries no credential. `cert_der` is the DER
    /// client certificate; `key_pkcs8_der` its PKCS#8 private key.
    pub fn connect_client_cert(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        cert_der: Vec<u8>,
        key_pkcs8_der: Vec<u8>,
        timeout: Duration,
    ) -> Result<Self> {
        let identity = ClientIdentity { cert_der, key_pkcs8_der };
        Self::connect_inner(host, port, path, client, language, None, Some(identity), false, timeout)
    }

    /// Phase-0 (WASM plan, `docs/plan-wsrfc-wasm.md`): as
    /// [`WsTransport::connect_client_cert`] but with the **browser-equivalent
    /// header-light upgrade** (`ws::upgrade_request_minimal` — no `sap-*`
    /// headers). Probes whether the ICM accepts an upgrade a browser could send.
    pub fn connect_client_cert_minimal(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        cert_der: Vec<u8>,
        key_pkcs8_der: Vec<u8>,
        timeout: Duration,
    ) -> Result<Self> {
        let identity = ClientIdentity { cert_der, key_pkcs8_der };
        Self::connect_inner(host, port, path, client, language, None, Some(identity), true, timeout)
    }

    /// Phase-0 (WASM plan): the fully browser-equivalent connect — header-light
    /// upgrade **and no client certificate** (a browser can present neither the
    /// `sap-*` headers nor a cert programmatically). Server-authenticated TLS
    /// only. Probes whether a browser could reach the endpoint at all.
    pub fn connect_minimal(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        timeout: Duration,
    ) -> Result<Self> {
        Self::connect_inner(host, port, path, client, language, None, None, true, timeout)
    }

    fn connect_inner(
        host: &str,
        port: u16,
        path: &str,
        client: &str,
        language: &str,
        basic_auth_b64: Option<&str>,
        client_identity: Option<ClientIdentity>,
        minimal_upgrade: bool,
        timeout: Duration,
    ) -> Result<Self> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(io)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)));
        let config = match client_identity {
            Some(id) => {
                let cert = rustls::pki_types::CertificateDer::from(id.cert_der);
                let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(id.key_pkcs8_der),
                );
                builder.with_client_auth_cert(vec![cert], key).map_err(io)?
            }
            None => builder.with_no_client_auth(),
        };

        let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).map_err(io)?;
        let conn = rustls::ClientConnection::new(Arc::new(config), server_name).map_err(io)?;

        let addr = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| io(format!("cannot resolve {host}:{port}")))?;
        let sock = TcpStream::connect_timeout(&addr, timeout)?;
        sock.set_read_timeout(Some(timeout))?;
        sock.set_write_timeout(Some(timeout))?;
        let mut tls = rustls::StreamOwned::new(conn, sock);

        // HTTP/1.1 upgrade. A 16-byte key derived from the connection.
        let key = ws_key(&tls);
        let request = if minimal_upgrade {
            ws::upgrade_request_minimal(&format!("{host}:{port}"), path, &key)
        } else {
            ws::upgrade_request_auth(
                &format!("{host}:{port}"),
                path,
                &key,
                client,
                language,
                basic_auth_b64,
            )
        };
        tls.write_all(request.as_bytes())?;
        tls.flush()?;

        let (head, leftover) = read_http_head(&mut tls)?;
        let (rfcprot_vers, rfcser_vers) = ws::parse_upgrade_response(&head, &key)
            .map_err(|e| Error::Io(std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())))?;

        Ok(WsTransport {
            tls,
            reasm: Reassembler::new(),
            pending: leftover,
            mask_ctr: 0x9e3779b9,
            rfcprot_vers,
            rfcser_vers,
        })
    }

    /// Sends one RFC_PRO record as a masked binary WebSocket message.
    pub fn send_record(&mut self, payload: &[u8]) -> Result<()> {
        self.mask_ctr = self.mask_ctr.wrapping_mul(1664525).wrapping_add(1013904223);
        let mask = self.mask_ctr.to_be_bytes();
        let mut frame = Vec::with_capacity(payload.len() + 8);
        ws::encode(OpCode::Binary, true, payload, Some(mask), &mut frame);
        self.tls.write_all(&frame)?;
        self.tls.flush()?;
        Ok(())
    }

    /// Receives one RFC_PRO record (one WebSocket message), answering Ping and
    /// surfacing Close as an error.
    pub fn recv_record(&mut self) -> Result<Vec<u8>> {
        loop {
            // Try to decode from what we already have.
            match self.reasm.push(&self.pending).map_err(io)? {
                (Event::Message(m), n) => {
                    self.pending.drain(..n);
                    return Ok(m);
                }
                (Event::Control(op, data), n) => {
                    self.pending.drain(..n);
                    match op {
                        OpCode::Ping => {
                            let mut pong = Vec::new();
                            ws::encode(OpCode::Pong, true, &data, Some([0, 0, 0, 0]), &mut pong);
                            self.tls.write_all(&pong)?;
                            self.tls.flush()?;
                        }
                        OpCode::Close => {
                            return Err(Error::ConnectionClosed { during: "wsrfc recv" });
                        }
                        _ => {}
                    }
                }
                (Event::NeedMore, n) => {
                    self.pending.drain(..n);
                    let mut buf = [0u8; 16 * 1024];
                    let read = crate::transport::read_retrying(&mut self.tls, &mut buf)?;
                    if read == 0 {
                        return Err(Error::ConnectionClosed { during: "wsrfc recv" });
                    }
                    self.pending.extend_from_slice(&buf[..read]);
                }
            }
        }
    }

    /// Bounds the underlying TCP read/write round trips to `timeout`, so the
    /// pool's `acquire_timeout` covers a liveness ping over wsRFC too.
    pub fn set_io_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.tls.sock.set_read_timeout(Some(timeout))?;
        self.tls.sock.set_write_timeout(Some(timeout))?;
        Ok(())
    }

    /// Changes only the read timeout (`None`: without limit).
    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> std::io::Result<()> {
        self.tls.sock.set_read_timeout(timeout)
    }
}

use std::net::ToSocketAddrs;

/// A 16-byte, base64-encoded WebSocket key, derived cheaply from the TLS
/// connection's handshake so it varies per connection without a RNG dependency.
fn ws_key(tls: &rustls::StreamOwned<rustls::ClientConnection, TcpStream>) -> String {
    let mut seed = [0u8; 16];
    // The negotiated protocol/cipher and the local port give per-connection
    // variation; the key need only be unpredictable enough for the accept echo.
    let port = tls.sock.local_addr().map(|a| a.port()).unwrap_or(0);
    seed[..2].copy_from_slice(&port.to_be_bytes());
    let ptr = tls as *const _ as usize as u64;
    seed[2..10].copy_from_slice(&ptr.to_be_bytes());
    ws::base64_key(&seed)
}

/// Reads bytes until the end of the HTTP response head (`\r\n\r\n`), returning
/// the head as a string and any bytes read past it (the first WS frame bytes).
fn read_http_head(
    tls: &mut rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
) -> Result<(String, Vec<u8>)> {
    let mut acc = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&acc[..pos]).into_owned();
            let leftover = acc[pos + 4..].to_vec();
            return Ok((head, leftover));
        }
        let n = crate::transport::read_retrying(tls, &mut buf)?;
        if n == 0 {
            return Err(Error::ConnectionClosed { during: "wsrfc upgrade" });
        }
        acc.extend_from_slice(&buf[..n]);
        if acc.len() > 64 * 1024 {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "wsRFC upgrade response head too large",
            )));
        }
    }
}

impl crate::transport::SocketBacked for rustls::StreamOwned<rustls::ClientConnection, TcpStream> {
    fn socket(&self) -> &TcpStream {
        &self.sock
    }
}
