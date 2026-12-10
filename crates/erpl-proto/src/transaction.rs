//! Transactional RFC: transaction IDs and exactly-once semantics.
//!
//! See `docs/spec/09-transactions.md`.
//!
//! A transaction ID (TID) is what makes a call idempotent across retries. The
//! server records it, so re-sending a call that already ran is recognised and
//! discarded rather than executed twice — which is the whole point when the
//! call posts a document.
//!
//! The lifecycle is:
//!
//! 1. `API_CREATE_TID` obtains a TID from the server
//! 2. the work is performed, carrying that TID
//! 3. `API_CLEAR_TID` confirms it, releasing the server's record
//!
//! Step 2 is the caller's, and it is where this module deliberately stops
//! short: see the note on `Transaction`.

use crate::client::Connection;
use crate::error::{Error, Result};
use core::fmt;

/// A 24-character transaction ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Tid(String);

impl Tid {
    /// Wraps an existing TID, e.g. one recovered from a log after a crash.
    pub fn new(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        if value.len() != TID_LEN {
            return Err(Error::UnexpectedRecord {
                during: "transaction id",
                got: format!("a TID is {TID_LEN} characters, got {}", value.len()),
            });
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Tid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Length of a TID as the server issues it.
pub const TID_LEN: usize = 24;

impl Connection {
    /// Asks the server for a transaction ID.
    pub fn create_tid(&mut self) -> Result<Tid> {
        let result = self.invoke("API_CREATE_TID", &[] as &[(&str, crate::RfcValue)])?;
        let value = result.value("TID").ok_or_else(|| Error::UnexpectedRecord {
            during: "API_CREATE_TID",
            got: "response without a TID".into(),
        })?;

        // `TID` is declared as a DDIC structure of 48 bytes, not as CHAR, so it
        // decodes to a byte image rather than text. Rendering those bytes as
        // hex would give a plausible 96-character string that is not the TID.
        let text = match value {
            crate::RfcValue::Bytes(bytes) => erpl_proto_wire::types::from_utf16le(bytes),
            crate::RfcValue::Text(t) => t.clone(),
            other => {
                return Err(Error::UnexpectedRecord {
                    during: "API_CREATE_TID",
                    got: format!("unexpected TID value {other:?}"),
                })
            }
        };
        Tid::new(text.trim().to_string())
    }

    /// Confirms a transaction, releasing the server's record of it.
    ///
    /// Until this runs the server keeps the TID, so an unconfirmed transaction
    /// leaves state behind. Confirming a TID the server has forgotten is not
    /// an error — that is what makes retrying a confirmation safe.
    pub fn confirm_tid(&mut self, tid: &Tid) -> Result<()> {
        // Sent as the same 48-byte UTF-16 image the server issued.
        let image = erpl_proto_wire::types::utf16le(tid.as_str());
        self.invoke("API_CLEAR_TID", &[("TID", crate::RfcValue::Bytes(image))])?;
        Ok(())
    }
}

/// A transaction whose ID is confirmed on drop.
///
/// # What this does and does not give you
///
/// It manages the TID lifecycle, which is what makes a retry safe: the same TID
/// re-sent is recognised by the server. [`Transaction::submit`] additionally
/// queues a call for background execution, the equivalent of ABAP's
/// `CALL FUNCTION ... IN BACKGROUND TASK` (spec TXN-3).
pub struct Transaction<'a> {
    connection: &'a mut Connection,
    tid: Tid,
    confirmed: bool,
    /// Where queued calls are aimed. `None` means this system.
    destination: Option<String>,
    /// Units of work queued so far. The server numbers them from one within a
    /// TID, and re-using a number would overwrite the earlier call.
    submitted: u32,
    /// The inbound queue a qRFC unit is held in (spec TXN-5).
    queue: Option<String>,
}

/// Kernel release announced in a queued call, as in a live one.
const KERNEL: &str = "753";

/// Program name reported in the unit of work. It shows up in the server's
/// transactional RFC monitor, so it says what queued the call.
const PROGRAM_NAME: &str = "erpl_proto";

/// The local host name, as the unit of work reports it.
fn hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

impl<'a> Transaction<'a> {
    /// Starts a transaction with a freshly issued TID.
    pub fn begin(connection: &'a mut Connection) -> Result<Self> {
        let tid = connection.create_tid()?;
        Ok(Self {
            connection,
            tid,
            confirmed: false,
            submitted: 0,
            destination: None,
            queue: None,
        })
    }

    /// Resumes a transaction whose TID is already known, after a crash or a
    /// process restart.
    pub fn resume(connection: &'a mut Connection, tid: Tid) -> Self {
        Self {
            connection,
            tid,
            confirmed: false,
            submitted: 0,
            destination: None,
            queue: None,
        }
    }

    pub fn tid(&self) -> &Tid {
        &self.tid
    }

    /// The connection, for performing the transaction's work.
    pub fn connection(&mut self) -> &mut Connection {
        self.connection
    }

    /// Confirms the transaction.
    ///
    /// Called automatically on drop; calling it explicitly lets the error be
    /// handled rather than ignored, which is why it is worth doing.
    pub fn confirm(mut self) -> Result<()> {
        self.confirmed = true;
        let tid = self.tid.clone();
        self.connection.confirm_tid(&tid)
    }

    /// Queues a call for background execution under this transaction.
    ///
    /// Spec TXN-3. The call is serialised and handed to `ARFC_DEST_SHIP`
    /// rather than executed: it runs on the server afterwards, and returns
    /// nothing here. A failure to *queue* is reported; a failure to *execute*
    /// surfaces later in the server's transactional RFC monitor, which is
    /// inherent to queued execution rather than a limitation of this client.
    ///
    /// Confirming the transaction is what releases the unit of work, so a
    /// queued call that is never confirmed stays pending on the server.
    pub fn submit<V: Into<crate::RfcValue> + Clone>(
        &mut self,
        function: &str,
        params: &[(&str, V)],
    ) -> Result<()> {
        self.submit_with_tables(function, params, &[])
    }

    /// Queues a call that carries input tables.
    ///
    /// Row widths come from the function interface, as they do for a live call.
    pub fn submit_with_tables<V: Into<crate::RfcValue> + Clone>(
        &mut self,
        function: &str,
        params: &[(&str, V)],
        tables: &[(&str, Vec<String>)],
    ) -> Result<()> {
        let meta = self.connection.describe(function)?;
        let mut inputs = Vec::with_capacity(tables.len());
        for (name, rows) in tables {
            let row_bytes = meta
                .parameter(name)
                .map(|p| p.length_bytes as usize)
                .ok_or_else(|| Error::UnexpectedRecord {
                    during: "ARFC_DEST_SHIP",
                    got: format!("{function} has no table parameter {name}"),
                })?;
            inputs.push(crate::TableInput {
                name: name.to_string(),
                rows: crate::TableRows::Text(rows.clone()),
                row_bytes,
            });
        }
        self.submit_encoded(function, params, &inputs)
    }

    /// Queues a call whose tables are already encoded.
    ///
    /// The text form above builds its rows from the function interface, which
    /// is right for a caller holding strings. A caller that already holds
    /// [`crate::TableInput`]s — the nwrfc shim, which built them from a
    /// function handle's containers — must ship exactly those, or a queued
    /// call would be laid out differently from the live call it mirrors.
    pub fn submit_with_table_inputs<V: Into<crate::RfcValue> + Clone>(
        &mut self,
        function: &str,
        params: &[(&str, V)],
        tables: &[crate::TableInput],
    ) -> Result<()> {
        self.submit_encoded(function, params, tables)
    }

    fn submit_encoded<V: Into<crate::RfcValue> + Clone>(
        &mut self,
        function: &str,
        params: &[(&str, V)],
        tables: &[crate::TableInput],
    ) -> Result<()> {
        // A longer name would be cut to the field's 24 characters and the unit
        // filed under a different queue than the caller named.
        if let Some(queue) = &self.queue {
            if queue.encode_utf16().count() > 24 || queue.trim().is_empty() {
                return Err(Error::Unsupported {
                    feature: "qRFC queue name",
                    detail: format!("queue name {queue:?} must be 1 to 24 characters"),
                });
            }
        }
        let counter = self.submitted + 1;
        let imports = self.connection.encode_parameters(function, params)?;
        // With the caller's session ahead of the call (spec TXN-6): the server
        // runs it later and restores the caller's attributes from it.
        let identity = self.connection.client_identity();
        let nonce = *self.connection.nonce();
        let payload = erpl_proto_wire::arfc::serialise_queued_call(
            function, KERNEL, &imports, tables, &nonce, &identity,
        )
        .map_err(|e| match e {
            erpl_proto_wire::arfc::ArfcError::Table(e) => Error::Table(e),
            erpl_proto_wire::arfc::ArfcError::Pro(e) => Error::Pro(e),
        })?;

        // A call larger than one DATA row continues in further rows (spec
        // TXN-4); a call too large for the server is refused by the server.
        let host = hostname();
        let destination = self
            .destination
            .as_deref()
            .unwrap_or(erpl_proto_wire::arfc::EXTERNAL_DEST);
        let state = erpl_proto_wire::arfc::state_row_queued(
            self.tid.as_str(),
            destination,
            function,
            &host,
            PROGRAM_NAME,
            counter,
            self.queue.as_deref(),
        );
        let data =
            erpl_proto_wire::arfc::data_rows_to(self.tid.as_str(), destination, &payload, counter);

        self.connection.invoke_with_table_inputs(
            "ARFC_DEST_SHIP",
            &[] as &[(&str, crate::RfcValue)],
            &[
                crate::TableInput {
                    name: "STATE".into(),
                    rows: crate::TableRows::Raw(vec![state]),
                    row_bytes: erpl_proto_wire::arfc::STATE_ROW_BYTES,
                },
                crate::TableInput {
                    name: "DATA".into(),
                    rows: crate::TableRows::Raw(data),
                    row_bytes: erpl_proto_wire::arfc::DATA_ROW_BYTES,
                },
            ],
        )?;

        self.submitted = counter;
        Ok(())
    }

    /// Aims queued calls at an RFC destination rather than at this system.
    ///
    /// A queued call to a destination of type T is how an SAP system reaches a
    /// registered server, so this is what makes the system call *us*.
    pub fn to_destination(mut self, destination: impl Into<String>) -> Self {
        self.destination = Some(destination.into());
        self
    }

    /// Makes this a qRFC unit: the receiving system holds it in the inbound
    /// queue `queue` and runs the queue's units in order once the queue is
    /// activated (spec TXN-5). Queue names are at most 24 characters.
    pub fn in_queue(mut self, queue: impl Into<String>) -> Self {
        self.queue = Some(queue.into());
        self
    }

    /// The inbound queue, for a qRFC unit.
    pub fn queue(&self) -> Option<&str> {
        self.queue.as_deref()
    }

    /// How many calls have been queued under this transaction.
    pub fn submitted(&self) -> u32 {
        self.submitted
    }

    /// Abandons the transaction without confirming.
    ///
    /// The server keeps the TID, so the same work can be retried under it
    /// later. Use after a failure whose outcome is unknown.
    pub fn abandon(mut self) -> Tid {
        self.confirmed = true;
        self.tid.clone()
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if self.confirmed {
            return;
        }
        // A confirmation failure cannot be reported from `drop`, and the
        // consequence of missing one is a stale server-side record rather than
        // lost or duplicated work — so it is swallowed here. Call `confirm`
        // explicitly to see the error.
        let tid = self.tid.clone();
        let _ = self.connection.confirm_tid(&tid);
    }
}
