//! Sans-IO wire codecs for the SAP RFC protocol.
//!
//! This crate performs no I/O. It turns bytes into protocol structures and back,
//! so the same codecs serve the blocking client, the async client, the RFC
//! server and the tracing proxy without any of them being able to drift apart.
//!
//! Every rule implemented here is specified in `docs/spec/`, and every rule
//! there cites the packet capture that evidences it.

#![forbid(unsafe_code)]

pub mod appc;
pub mod arfc;
pub mod asxml;
pub mod basxml;
pub mod bgrfc;
pub mod bgrfc_templates;
pub mod compress;
pub mod cpic;
pub mod decfloat;
pub mod deep;
pub mod frag_templates;
pub mod ms_templates;
pub mod ni;
pub mod ws;
pub mod password;
pub mod router;
pub mod server;
pub mod server_templates;
pub mod snc_templates;
pub mod templates;
pub mod types;
pub mod utclong;
