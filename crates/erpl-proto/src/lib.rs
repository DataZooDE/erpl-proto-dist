//! SAP RFC client.
//!
//! A blocking client over the sans-IO codecs in `erpl-proto-wire`. The async
//! frontend will drive the same state machine; nothing protocol-shaped lives
//! here beyond sequencing.
//!
//! # Diagnostics
//!
//! Tracing is gated by environment variables (set = on) rather than a logging
//! framework, so a diagnostic build needs no extra dependency. The complete
//! set of toggles, in one place:
//!
//! - `SAPRFC_TRACE_WIRE` — dumps every record this client sends and receives to
//!   stderr, RFC_PRO fields rendered by name with sensitive values redacted
//!   (spec `Tag::is_sensitive`), non-RFC_PRO payloads as a hex window.
//! - `SAPRFC_TRACE_ABI` — (C shim, `erpl-proto-nwrfc`) traces the typed accessor
//!   entry points as erpl calls them.
//! - `SAPRFC_TRACE_INVOKE` — (C shim) traces `RfcInvoke` argument and result
//!   marshalling.
//! - `SAPRFC_TRACE_STUBS` — (C shim) logs when an unimplemented entry point is
//!   hit, so a missing function surfaces by name instead of as a silent no-op.
//!
//! A wire desync additionally carries a hex window of the surrounding bytes in
//! its error ([`Error::WireDesync`]) whether or not tracing is on.

pub mod basxml;
pub mod throughput;
pub mod client;
pub mod transport;
#[cfg(feature = "wsrfc")]
pub mod wsrfc;
#[cfg(feature = "async")]
pub mod asynch;
pub mod error;
pub mod meta;
pub mod meta_cache;
pub mod msserv;
pub mod pool;
mod image_buf;
mod rows;
pub mod server;
pub mod server_pool;
pub mod ser;
pub mod structure;
pub mod bgrfc;
pub mod transaction;
pub mod table;

pub use client::{
    CallResult, CallbackAnswer, CallbackHandler, CallbackRequest, Connection, ConnectionParams, DeepElement, DeepInput, DeepNode, DeepValue, SystemInfo, Table, TableInput, TableRows,
};
pub use error::{is_metadata_mismatch, Error, Result};
#[cfg(feature = "async")]
pub use asynch::AsyncConnection;
pub use meta::{initial_value, Direction, FunctionMeta, ParameterMeta, RfcType};
pub use transport::CancelHandle;
pub use meta_cache::{MetaCache, MetaCacheStats};
pub use erpl_proto_wire::types::{RfcValue, ValueError};
/// Decodes a value as it arrives at a *server* (spec SRV-7): fixed-width text
/// one byte per character, numbers in binary. A reply uses different rules, so
/// a server that decodes its inbound parameters with the client's decoder gets
/// numbers wrong without failing.
pub use erpl_proto_wire::types::{decode_inbound_value, decode_inbound_value_scaled};

/// Decodes UTF-16LE, as SAP sends text after codepage negotiation.
pub use erpl_proto_wire::types::from_utf16le as decode_utf16le;
pub use pool::{Pool, PoolOptions, PooledConnection};
pub use image_buf::{map_fallbacks, ImageBuf, MAP_THRESHOLD};
pub use rows::Rows;
pub use structure::{decode_dfies_row, FieldMeta, StructureMeta};
pub use msserv::AppServer;
pub use erpl_proto_wire::server::InboundCall;
pub use server::{export_value, RegisteredServer, ServerFailure, ServerParams};
pub use server_pool::{serve, CallHandler, Dispatcher, Outcome, ServerPool};
pub use table::{ReadTableOptions, Row};
pub use transaction::{Tid, Transaction};

/// SNC configuration types, re-exported so callers need not depend on the
/// `erpl-proto-snc` crate directly.
#[cfg(feature = "snc")]
pub use erpl_proto_snc::{Qop, SncConfig};

/// The gateway port a set of parameters resolves to.
///
/// Exposed because the answer is not obvious: it is `33NN` normally and `48NN`
/// under SNC, unless an explicit port overrides both.
pub fn gateway_port_for(params: &ConnectionParams) -> u16 {
    client::gateway_port(params)
}
