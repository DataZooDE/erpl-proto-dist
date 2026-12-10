//! Background RFC units (spec BGR-1..BGR-11).
//!
//! A unit is given an identity by the server, filled with one or more calls,
//! shipped, and later confirmed — the same shape as [`crate::transaction`],
//! with a different set of function modules and a container payload.
//!
//! Nothing here is a new transport: all four steps are ordinary remote calls
//! (BGR-1), and everything inside the container past its function name is an
//! ordinary field sequence (BGR-9), so the existing encoder writes it.

use crate::{Connection, Error, Result};
use erpl_proto_wire::bgrfc::{
    build_sdata, build_sstate, build_supportability, UnitAttributes, UnitCall,
};
use erpl_proto_wire::types::{RfcType, RfcValue};

/// `UNIT_KIND` as the Int4 the interface declares (spec BGR-8).
const KIND_TRANSACTIONAL: i64 = i32::from_le_bytes([0x49, 0xa0, 0xfe, 0x53]) as i64;
const KIND_QUEUED: i64 = i32::from_le_bytes([0x47, 0xa0, 0xfe, 0x53]) as i64;

/// A unit's state, as `BGRFC_CHECK_UNIT_STATE_SERVER` reports it.
///
/// The server sends codes in the 22200s; the variants are the states SAP's SDK
/// reports for them (`RFC_UNIT_STATE`), measured pair by pair (spec BGR-14).
/// `Created` and `Executed` exist only on the server side of the reference's
/// API and never come back from a state check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitState {
    NotFound,
    InProcess,
    Committed,
    RolledBack,
    Confirmed,
    Created,
    Executed,
    /// A code no measurement has explained yet, kept rather than guessed.
    Unknown(i64),
}

impl UnitState {
    /// Maps the server's `STATE` code (spec BGR-14). Only measured codes are
    /// mapped; the reference's `IN_PROCESS` has never been provoked, so its
    /// code is not known and arrives as `Unknown`.
    pub fn from_wire(code: i64) -> Self {
        match code {
            22_202 => UnitState::Committed,
            22_203 => UnitState::Confirmed,
            22_206 => UnitState::NotFound,
            22_208 => UnitState::RolledBack,
            other => UnitState::Unknown(other),
        }
    }

    /// The reference's own number for this state (`RFC_UNIT_STATE`, which
    /// PyRFC's `UnitState` repeats), or `None` for a code nobody has named.
    pub fn reference_value(self) -> Option<i64> {
        Some(match self {
            UnitState::NotFound => 0,
            UnitState::InProcess => 1,
            UnitState::Committed => 2,
            UnitState::RolledBack => 3,
            UnitState::Confirmed => 4,
            UnitState::Created => 5,
            UnitState::Executed => 6,
            UnitState::Unknown(_) => return None,
        })
    }

    /// Whether the unit reached the backend and will run (or has).
    pub fn is_accepted(self) -> bool {
        matches!(
            self,
            UnitState::Committed | UnitState::Executed | UnitState::Confirmed
        )
    }
}

/// A background unit being assembled.
pub struct BackgroundUnit {
    id: [u8; 16],
    queues: Vec<String>,
    attributes: UnitAttributes,
    calls: Vec<UnitCall>,
}

impl BackgroundUnit {
    /// Asks the server for a unit identity (`BGRFC_GET_UNIT_ID`).
    pub fn begin(conn: &mut Connection) -> Result<Self> {
        let result = conn.invoke("BGRFC_GET_UNIT_ID", &[] as &[(&str, &str)])?;
        let raw = match result.value("UNIT_ID") {
            Some(RfcValue::Bytes(b)) => b.clone(),
            Some(RfcValue::Undecoded { bytes, .. }) => bytes.clone(),
            _ => {
                return Err(Error::UnexpectedRecord {
                    during: "BGRFC_GET_UNIT_ID",
                    got: "no UNIT_ID in the reply".into(),
                })
            }
        };
        if raw.len() != 16 {
            return Err(Error::UnexpectedRecord {
                during: "BGRFC_GET_UNIT_ID",
                got: format!("a {}-byte unit id, expected 16", raw.len()),
            });
        }
        let mut id = [0u8; 16];
        id.copy_from_slice(&raw);
        Ok(Self {
            id,
            queues: Vec::new(),
            attributes: UnitAttributes::default(),
            calls: Vec::new(),
        })
    }

    /// A unit under an identity the server issued earlier, rebuilt without a
    /// round trip -- for a caller that keeps only the id between the steps,
    /// as a binding that hands its users a plain value does. The queue names
    /// and attributes are set again with [`Self::with_queues`] and
    /// [`Self::with_attributes`], since the server does not hand them back.
    pub fn from_id(id: [u8; 16]) -> Self {
        Self {
            id,
            queues: Vec::new(),
            attributes: UnitAttributes::default(),
            calls: Vec::new(),
        }
    }

    /// The unit's identity, as 32 hex characters — the form the reference
    /// shows a caller.
    pub fn id(&self) -> String {
        self.id.iter().map(|b| format!("{b:02X}")).collect()
    }

    pub fn raw_id(&self) -> &[u8; 16] {
        &self.id
    }

    /// Queue names. Any number may be given, which is what separates a
    /// background unit from a classic qRFC's single queue.
    pub fn with_queues<I, S>(mut self, queues: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.queues = queues.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_attributes(mut self, attributes: UnitAttributes) -> Self {
        self.attributes = attributes;
        self
    }

    /// Whether this unit is queued (type Q) rather than plain (type T).
    pub fn is_queued(&self) -> bool {
        !self.queues.is_empty()
    }

    /// Adds a call, with its parameters already encoded for the wire.
    pub fn push_call(&mut self, call: UnitCall) -> &mut Self {
        self.calls.push(call);
        self
    }

    /// Adds a call, encoding its parameters against the function's interface.
    pub fn add_call<V: Into<RfcValue> + Clone>(
        &mut self,
        conn: &mut Connection,
        function: &str,
        parameters: &[(&str, V)],
    ) -> Result<&mut Self> {
        self.add_call_with_tables(conn, function, parameters, Vec::new())
    }

    /// Adds a call with `TABLES` parameters already laid out as rows (spec
    /// BGR-15) -- what the nwrfc shim holds after a caller filled a function
    /// handle. The block also records whether the module is basXML-enabled.
    pub fn add_call_with_tables<V: Into<RfcValue> + Clone>(
        &mut self,
        conn: &mut Connection,
        function: &str,
        parameters: &[(&str, V)],
        tables: Vec<crate::TableInput>,
    ) -> Result<&mut Self> {
        let encoded = conn.encode_parameters(function, parameters)?;
        let basxml = conn.describe(function)?.basxml;
        self.calls.push(UnitCall {
            function: function.to_string(),
            parameters: encoded,
            tables,
            basxml,
        });
        Ok(self)
    }

    /// Adds a call whose table rows are text, row widths from the interface.
    pub fn add_call_with_text_tables<V: Into<RfcValue> + Clone>(
        &mut self,
        conn: &mut Connection,
        function: &str,
        parameters: &[(&str, V)],
        tables: &[(&str, Vec<String>)],
    ) -> Result<&mut Self> {
        let meta = conn.describe(function)?;
        let mut inputs = Vec::with_capacity(tables.len());
        for (name, rows) in tables {
            let row_bytes = meta
                .parameter(name)
                .map(|p| p.length_bytes as usize)
                .ok_or_else(|| Error::UnexpectedRecord {
                    during: "BGRFC_DEST_SHIP",
                    got: format!("{function} has no table parameter {name}"),
                })?;
            inputs.push(crate::TableInput {
                name: name.to_string(),
                rows: crate::TableRows::Text(rows.clone()),
                row_bytes,
            });
        }
        self.add_call_with_tables(conn, function, parameters, inputs)
    }

    /// Ships the unit (`BGRFC_DEST_SHIP`).
    pub fn submit(&self, conn: &mut Connection) -> Result<()> {
        if self.calls.is_empty() {
            return Err(Error::UnexpectedRecord {
                during: "BGRFC_DEST_SHIP",
                got: "a unit with no calls".into(),
            });
        }
        let identity = conn.client_identity();
        let sdata = build_sdata(&self.calls, conn.nonce(), &identity, "4103").map_err(|e| {
            Error::UnexpectedRecord {
                during: "BGRFC_DEST_SHIP",
                got: format!("could not build the unit container: {e}"),
            }
        })?;
        let created = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let sstate = build_sstate(
            &self.id,
            self.is_queued(),
            &identity,
            &self.attributes,
            created,
        );
        let support = build_supportability(&self.id, self.is_queued(), &self.attributes);

        // The queue names travel as a *deep* table, not a classic one: the
        // reference sends `<OUT_IN_QUEUE_NAME_TAB></OUT_IN_QUEUE_NAME_TAB>`
        // in a 0x3c05 field (spec DEEP-1, BGR-5). Sent as a classic table the
        // whole call is refused with DO410, "runtime object could not be
        // read" -- ABAP failing to deserialize the request, which names no
        // parameter and points at nothing.
        let queues = erpl_proto_wire::deep::DeepInput::table(
            "OUT_IN_QUEUE_NAME_TAB",
            self.queues
                .iter()
                .map(|q| vec![(String::new(), RfcValue::Text(q.clone()))])
                .collect(),
        );

        conn.invoke_with_deep(
            "BGRFC_DEST_SHIP",
            &[
                // `Undecoded` rather than `Bytes`, so the encoder passes the
                // bytes through untouched. `SUPPORTABILITY_INFO` declares 112
                // -- the row width padded for alignment -- while the reference
                // sends the 108 its fields occupy (spec TBL-1). Padded to the
                // declared width ABAP refuses the whole call.
                ("SDATA", RfcValue::Bytes(sdata)),
                (
                    "SSTATE",
                    RfcValue::Undecoded {
                        ty: RfcType::Structure,
                        bytes: sstate,
                    },
                ),
                (
                    "SUPPORTABILITY_INFO",
                    RfcValue::Undecoded {
                        ty: RfcType::Structure,
                        bytes: support,
                    },
                ),
                ("SHUTDOWN_ACTIVE", RfcValue::Text(" ".into())),
            ],
            &[],
            &[queues],
        )?;
        Ok(())
    }

    /// Reads the unit's state (`BGRFC_CHECK_UNIT_STATE_SERVER`).
    ///
    /// There is no tRFC counterpart: the reference refuses a state check on a
    /// classic unit outright (spec BGR-1).
    pub fn state(&self, conn: &mut Connection) -> Result<UnitState> {
        unit_state(conn, &self.id, self.is_queued())
    }

    /// Confirms the unit (`BGRFC_DEST_CONFIRM`), releasing the server's record
    /// of it.
    pub fn confirm(&self, conn: &mut Connection) -> Result<()> {
        confirm_unit(conn, &self.id, self.is_queued())
    }
}

/// Parses a unit id from the 32 hex characters [`BackgroundUnit::id`] gives.
pub fn parse_unit_id(text: &str) -> Result<[u8; 16]> {
    let bad = || Error::UnexpectedRecord {
        during: "a bgRFC unit id",
        got: format!("{text:?} is not 32 hexadecimal characters"),
    };
    let bytes = text.as_bytes();
    // Checked digit by digit: `from_str_radix` would also take a sign.
    if bytes.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad());
    }
    let nibble = |b: u8| (b as char).to_digit(16).unwrap_or(0) as u8;
    let mut id = [0u8; 16];
    for (i, pair) in bytes.chunks(2).enumerate() {
        id[i] = nibble(pair[0]) << 4 | nibble(pair[1]);
    }
    Ok(id)
}

/// `UNIT_KIND` for a unit of this type (spec BGR-8).
fn kind_of(queued: bool) -> i64 {
    if queued {
        KIND_QUEUED
    } else {
        KIND_TRANSACTIONAL
    }
}

/// Reads a unit's state by its identity alone (`BGRFC_CHECK_UNIT_STATE_SERVER`,
/// spec BGR-14). `queued` must match how the unit was shipped: the server keys
/// its record on the id *and* the kind.
pub fn unit_state(conn: &mut Connection, id: &[u8; 16], queued: bool) -> Result<UnitState> {
    let result = conn.invoke(
        "BGRFC_CHECK_UNIT_STATE_SERVER",
        &[
            ("UNIT_ID", RfcValue::Bytes(id.to_vec())),
            ("UNIT_KIND", RfcValue::Int(kind_of(queued))),
        ],
    )?;
    let code = result
        .get_int("STATE")
        .ok_or_else(|| Error::UnexpectedRecord {
            during: "BGRFC_CHECK_UNIT_STATE_SERVER",
            got: "no STATE in the reply".into(),
        })?;
    Ok(UnitState::from_wire(code))
}

/// Confirms a unit by its identity alone (`BGRFC_DEST_CONFIRM`).
pub fn confirm_unit(conn: &mut Connection, id: &[u8; 16], queued: bool) -> Result<()> {
    conn.invoke(
        "BGRFC_DEST_CONFIRM",
        &[
            ("UNIT_ID", RfcValue::Bytes(id.to_vec())),
            ("UNIT_KIND", RfcValue::Int(kind_of(queued))),
        ],
    )?;
    Ok(())
}

/// Re-exported so a caller needs one import.
pub use erpl_proto_wire::bgrfc::{
    ClientIdentity as UnitClientIdentity, UnitAttributes as Attributes,
};
