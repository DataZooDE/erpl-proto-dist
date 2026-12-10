//! SAProuter route strings and the `NI_ROUTE` request.
//!
//! See `docs/spec/11-saprouter.md`.
//!
//! A SAProuter forwards a connection to a host the client cannot reach
//! directly, which is how most customer systems are reached. The client
//! connects to the first router, sends a route describing every hop including
//! the final target, and on success the router becomes transparent: the normal
//! NI conversation flows through it unchanged.

use core::fmt;

/// The request's leading eyecatcher.
pub const NI_ROUTE: &[u8] = b"NI_ROUTE\0";
/// Reply on success.
pub const NI_PONG: &[u8] = b"NI_PONG\0";

/// Route-request version.
const ROUTE_VERSION: u8 = 2;
/// NI version, as observed.
const NI_VERSION: u8 = 40;

/// One hop of a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub host: String,
    pub service: String,
    /// Router password, empty when none is required.
    pub password: String,
}

impl Hop {
    pub fn new(host: impl Into<String>, service: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            service: service.into(),
            password: String::new(),
        }
    }

    /// Encoded size: three NUL-terminated strings.
    fn encoded_len(&self) -> usize {
        self.host.len() + 1 + self.service.len() + 1 + self.password.len() + 1
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.host.as_bytes());
        out.push(0);
        out.extend_from_slice(self.service.as_bytes());
        out.push(0);
        out.extend_from_slice(self.password.as_bytes());
        out.push(0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// A route string that does not begin with `/H/`.
    Malformed(String),
    /// A `/H/` with no host after it, or `/S/` with no service.
    MissingValue(&'static str),
    /// A route needs at least the target.
    Empty,
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RouteError::Malformed(s) => {
                write!(f, "not a SAProuter route string: {s:?} (expected /H/host/S/service)")
            }
            RouteError::MissingValue(what) => write!(f, "route string has a /{what}/ with no value"),
            RouteError::Empty => write!(f, "a route needs at least one hop"),
        }
    }
}

impl core::error::Error for RouteError {}

/// Parses a route string such as `/H/router/S/3299/H/target/S/3300`.
///
/// `/H/` starts a hop, `/S/` gives its service and `/P/` its password. A hop
/// without a service defaults to `3299`, the conventional router port — which
/// is what makes the common `/H/router` form work.
pub fn parse_route(route: &str) -> Result<Vec<Hop>, RouteError> {
    let trimmed = route.trim();
    if trimmed.is_empty() {
        return Err(RouteError::Empty);
    }
    if !trimmed.starts_with("/H/") {
        return Err(RouteError::Malformed(trimmed.to_string()));
    }

    let mut hops: Vec<Hop> = Vec::new();
    let mut parts = trimmed.split('/').skip(1).peekable();

    while let Some(tag) = parts.next() {
        let value = parts.next();
        match tag {
            "H" => {
                let host = value.ok_or(RouteError::MissingValue("H"))?;
                if host.is_empty() {
                    return Err(RouteError::MissingValue("H"));
                }
                hops.push(Hop::new(host, DEFAULT_ROUTER_SERVICE));
            }
            "S" => {
                let service = value.ok_or(RouteError::MissingValue("S"))?;
                if service.is_empty() {
                    return Err(RouteError::MissingValue("S"));
                }
                hops.last_mut()
                    .ok_or(RouteError::Malformed(trimmed.to_string()))?
                    .service = service.to_string();
            }
            "P" | "W" => {
                let password = value.unwrap_or("");
                hops.last_mut()
                    .ok_or(RouteError::Malformed(trimmed.to_string()))?
                    .password = password.to_string();
            }
            "" => continue,
            other => return Err(RouteError::Malformed(format!("unknown segment /{other}/"))),
        }
    }

    if hops.is_empty() {
        return Err(RouteError::Empty);
    }
    Ok(hops)
}

/// Conventional SAProuter port.
pub const DEFAULT_ROUTER_SERVICE: &str = "3299";

/// Builds the `NI_ROUTE` request for a set of hops.
///
/// The last hop is the destination; every earlier one is a router. The header
/// carries the number of entries, how many remain after the first, the total
/// route length and the offset at which the remainder begins — all of which
/// are derived here rather than fixed, so a route of any depth works.
pub fn build_ni_route(hops: &[Hop]) -> Result<Vec<u8>, RouteError> {
    if hops.len() < 2 {
        // One hop means no router: the caller should connect directly.
        return Err(RouteError::Empty);
    }

    let mut route_data = Vec::new();
    for hop in hops {
        hop.encode(&mut route_data);
    }
    let first_len = hops[0].encoded_len();

    let mut out = Vec::with_capacity(NI_ROUTE.len() + 15 + route_data.len());
    out.extend_from_slice(NI_ROUTE);
    out.push(ROUTE_VERSION);
    out.push(NI_VERSION);
    out.push(hops.len() as u8);
    out.extend_from_slice(&((hops.len() - 1) as u32).to_be_bytes());
    out.extend_from_slice(&(route_data.len() as u32).to_be_bytes());
    out.extend_from_slice(&(first_len as u32).to_be_bytes());
    out.extend_from_slice(&route_data);
    Ok(out)
}

/// Whether a reply is the router's success acknowledgement.
pub fn is_pong(frame: &[u8]) -> bool {
    frame.starts_with(NI_PONG)
}
