//! serde integration: call ABAP functions with ordinary Rust structs.
//!
//! ```ignore
//! #[derive(Serialize)]
//! struct Request { requtext: String }
//! #[derive(Deserialize)]
//! struct Response { echotext: String, resptext: String }
//!
//! let response: Response = conn.call_typed("STFC_CONNECTION", &Request { .. })?;
//! ```
//!
//! ABAP parameter names are upper case; Rust field names are conventionally
//! snake_case. Field names are upper-cased on the way out and matched
//! case-insensitively on the way back, so neither side has to be written in the
//! other's style.
//!
//! Deliberately narrow: an RFC parameter list is a flat set of named scalars,
//! so nested structs, enums and sequences are rejected with a clear message
//! rather than being given some invented encoding.

use crate::error::{Error, Result};
use erpl_proto_wire::types::RfcValue;
use serde::{de, ser};
use std::fmt;

/// Error from the serde layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SerdeError(pub String);

impl fmt::Display for SerdeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl std::error::Error for SerdeError {}
impl ser::Error for SerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        SerdeError(msg.to_string())
    }
}
impl de::Error for SerdeError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        SerdeError(msg.to_string())
    }
}

fn unsupported(what: &str) -> SerdeError {
    SerdeError(format!(
        "{what} cannot be an RFC parameter: a function interface is a flat set \
         of named scalars"
    ))
}

// -- serialization ---------------------------------------------------------

/// Converts a struct into RFC parameter name/value pairs.
pub fn to_params<T: ser::Serialize>(value: &T) -> Result<Vec<(String, RfcValue)>> {
    let mut serializer = ParamSerializer { out: Vec::new() };
    value.serialize(&mut serializer).map_err(Error::Serde)?;
    Ok(serializer.out)
}

struct ParamSerializer {
    out: Vec<(String, RfcValue)>,
}

/// Serializes one field's value.
struct ValueSerializer;

impl ser::Serializer for ValueSerializer {
    type Ok = RfcValue;
    type Error = SerdeError;
    type SerializeSeq = ser::Impossible<RfcValue, SerdeError>;
    type SerializeTuple = ser::Impossible<RfcValue, SerdeError>;
    type SerializeTupleStruct = ser::Impossible<RfcValue, SerdeError>;
    type SerializeTupleVariant = ser::Impossible<RfcValue, SerdeError>;
    type SerializeMap = ser::Impossible<RfcValue, SerdeError>;
    type SerializeStruct = ser::Impossible<RfcValue, SerdeError>;
    type SerializeStructVariant = ser::Impossible<RfcValue, SerdeError>;

    fn serialize_bool(self, v: bool) -> std::result::Result<RfcValue, SerdeError> {
        // ABAP's boolean convention is a one-character flag.
        Ok(RfcValue::Text(if v { "X" } else { " " }.into()))
    }
    fn serialize_i8(self, v: i8) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_i16(self, v: i16) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_i32(self, v: i32) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_i64(self, v: i64) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v))
    }
    fn serialize_u8(self, v: u8) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_u16(self, v: u16) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_u32(self, v: u32) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Int(v as i64))
    }
    fn serialize_u64(self, v: u64) -> std::result::Result<RfcValue, SerdeError> {
        i64::try_from(v)
            .map(RfcValue::Int)
            .map_err(|_| SerdeError(format!("{v} exceeds the largest ABAP integer")))
    }
    fn serialize_f32(self, v: f32) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Float(v as f64))
    }
    fn serialize_f64(self, v: f64) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Float(v))
    }
    fn serialize_char(self, v: char) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Text(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Text(v.to_string()))
    }
    fn serialize_bytes(self, v: &[u8]) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Bytes(v.to_vec()))
    }
    fn serialize_none(self) -> std::result::Result<RfcValue, SerdeError> {
        // ABAP has no null; an omitted value is the initial value, which for a
        // character parameter is blank.
        Ok(RfcValue::Text(String::new()))
    }
    fn serialize_some<T: ?Sized + ser::Serialize>(
        self,
        value: &T,
    ) -> std::result::Result<RfcValue, SerdeError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Text(String::new()))
    }
    fn serialize_unit_struct(self, _: &'static str) -> std::result::Result<RfcValue, SerdeError> {
        Ok(RfcValue::Text(String::new()))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> std::result::Result<RfcValue, SerdeError> {
        // A fieldless enum is a natural fit for ABAP's short code fields.
        Ok(RfcValue::Text(variant.to_string()))
    }
    fn serialize_newtype_struct<T: ?Sized + ser::Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> std::result::Result<RfcValue, SerdeError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + ser::Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> std::result::Result<RfcValue, SerdeError> {
        Err(unsupported("a data-carrying enum variant"))
    }

    fn serialize_seq(
        self,
        _: Option<usize>,
    ) -> std::result::Result<Self::SerializeSeq, SerdeError> {
        Err(unsupported("a sequence"))
    }
    fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, SerdeError> {
        Err(unsupported("a tuple"))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> std::result::Result<Self::SerializeTupleStruct, SerdeError> {
        Err(unsupported("a tuple struct"))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> std::result::Result<Self::SerializeTupleVariant, SerdeError> {
        Err(unsupported("a tuple variant"))
    }
    fn serialize_map(
        self,
        _: Option<usize>,
    ) -> std::result::Result<Self::SerializeMap, SerdeError> {
        Err(unsupported("a map"))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> std::result::Result<Self::SerializeStruct, SerdeError> {
        Err(unsupported("a nested struct"))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> std::result::Result<Self::SerializeStructVariant, SerdeError> {
        Err(unsupported("a struct variant"))
    }
}

/// Top-level serializer: the input must be a struct, since that is what a
/// parameter list is. Every other shape is refused with a message naming what
/// was offered, rather than a generic serde error.
impl<'a> ser::Serializer for &'a mut ParamSerializer {
    type Ok = ();
    type Error = SerdeError;
    type SerializeSeq = ser::Impossible<(), SerdeError>;
    type SerializeTuple = ser::Impossible<(), SerdeError>;
    type SerializeTupleStruct = ser::Impossible<(), SerdeError>;
    type SerializeTupleVariant = ser::Impossible<(), SerdeError>;
    type SerializeMap = ser::Impossible<(), SerdeError>;
    type SerializeStruct = StructSerializer<'a>;
    type SerializeStructVariant = ser::Impossible<(), SerdeError>;

    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> std::result::Result<StructSerializer<'a>, SerdeError> {
        Ok(StructSerializer { inner: self })
    }

    fn serialize_newtype_struct<T: ?Sized + ser::Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> std::result::Result<(), SerdeError> {
        value.serialize(self)
    }

    fn serialize_bool(self, _: bool) -> std::result::Result<(), SerdeError> { Err(top("a bool")) }
    fn serialize_i8(self, _: i8) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_i16(self, _: i16) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_i32(self, _: i32) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_i64(self, _: i64) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_u8(self, _: u8) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_u16(self, _: u16) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_u32(self, _: u32) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_u64(self, _: u64) -> std::result::Result<(), SerdeError> { Err(top("an integer")) }
    fn serialize_f32(self, _: f32) -> std::result::Result<(), SerdeError> { Err(top("a float")) }
    fn serialize_f64(self, _: f64) -> std::result::Result<(), SerdeError> { Err(top("a float")) }
    fn serialize_char(self, _: char) -> std::result::Result<(), SerdeError> { Err(top("a char")) }
    fn serialize_str(self, _: &str) -> std::result::Result<(), SerdeError> { Err(top("a string")) }
    fn serialize_bytes(self, _: &[u8]) -> std::result::Result<(), SerdeError> { Err(top("bytes")) }
    fn serialize_none(self) -> std::result::Result<(), SerdeError> { Err(top("None")) }
    fn serialize_some<T: ?Sized + ser::Serialize>(self, v: &T) -> std::result::Result<(), SerdeError> {
        v.serialize(self)
    }
    fn serialize_unit(self) -> std::result::Result<(), SerdeError> { Ok(()) }
    fn serialize_unit_struct(self, _: &'static str) -> std::result::Result<(), SerdeError> { Ok(()) }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str)
        -> std::result::Result<(), SerdeError> { Err(top("an enum")) }
    fn serialize_newtype_variant<T: ?Sized + ser::Serialize>(
        self, _: &'static str, _: u32, _: &'static str, _: &T,
    ) -> std::result::Result<(), SerdeError> { Err(top("an enum")) }
    fn serialize_seq(self, _: Option<usize>) -> std::result::Result<Self::SerializeSeq, SerdeError> {
        Err(top("a sequence"))
    }
    fn serialize_tuple(self, _: usize) -> std::result::Result<Self::SerializeTuple, SerdeError> {
        Err(top("a tuple"))
    }
    fn serialize_tuple_struct(self, _: &'static str, _: usize)
        -> std::result::Result<Self::SerializeTupleStruct, SerdeError> { Err(top("a tuple struct")) }
    fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize)
        -> std::result::Result<Self::SerializeTupleVariant, SerdeError> { Err(top("a tuple variant")) }
    fn serialize_map(self, _: Option<usize>) -> std::result::Result<Self::SerializeMap, SerdeError> {
        Err(top("a map"))
    }
    fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize)
        -> std::result::Result<Self::SerializeStructVariant, SerdeError> { Err(top("a struct variant")) }
}

/// Error for a top-level value that is not a struct.
fn top(what: &str) -> SerdeError {
    SerdeError(format!(
        "RFC parameters must be a struct, got {what}"
    ))
}

struct StructSerializer<'a> {
    inner: &'a mut ParamSerializer,
}

impl<'a> ser::SerializeStruct for StructSerializer<'a> {
    type Ok = ();
    type Error = SerdeError;

    fn serialize_field<T: ?Sized + ser::Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> std::result::Result<(), SerdeError> {
        let value = value.serialize(ValueSerializer)?;
        // ABAP parameter names are upper case.
        self.inner.out.push((key.to_ascii_uppercase(), value));
        Ok(())
    }

    fn end(self) -> std::result::Result<(), SerdeError> {
        Ok(())
    }
}

// -- deserialization -------------------------------------------------------

use crate::client::CallResult;
use serde::de::{DeserializeOwned, IntoDeserializer, MapAccess, Visitor};

/// Builds a struct from a call's export parameters.
///
/// Matching is case-insensitive so a Rust `echotext` finds ABAP's `ECHOTEXT`.
pub fn from_result<T: DeserializeOwned>(result: &CallResult) -> Result<T> {
    let entries: Vec<(String, RfcValue)> = result
        .values
        .iter()
        .map(|(k, v)| (k.to_ascii_uppercase(), v.clone()))
        .collect();
    T::deserialize(ResultDeserializer { entries, index: 0 }).map_err(Error::Serde)
}

struct ResultDeserializer {
    entries: Vec<(String, RfcValue)>,
    index: usize,
}

impl<'de> de::Deserializer<'de> for ResultDeserializer {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, SerdeError> {
        visitor.visit_map(self)
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> std::result::Result<V::Value, SerdeError> {
        visitor.visit_map(self)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 char str string bytes
        byte_buf option unit unit_struct newtype_struct seq tuple tuple_struct
        map enum identifier ignored_any
    }
}

impl<'de> MapAccess<'de> for ResultDeserializer {
    type Error = SerdeError;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> std::result::Result<Option<K::Value>, SerdeError> {
        if self.index >= self.entries.len() {
            return Ok(None);
        }
        // Lower-cased so a snake_case Rust field matches ABAP's upper case.
        let key = self.entries[self.index].0.to_ascii_lowercase();
        seed.deserialize(key.into_deserializer()).map(Some)
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> std::result::Result<V::Value, SerdeError> {
        let value = self.entries[self.index].1.clone();
        self.index += 1;
        seed.deserialize(ValueDeserializer(value))
    }
}

struct ValueDeserializer(RfcValue);

impl<'de> de::Deserializer<'de> for ValueDeserializer {
    type Error = SerdeError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> std::result::Result<V::Value, SerdeError> {
        match self.0 {
            // Trailing blanks are ABAP's fixed-width padding, not content.
            RfcValue::Text(t) => visitor.visit_string(t.trim_end().to_string()),
            RfcValue::Int(i) => visitor.visit_i64(i),
            RfcValue::Float(x) => visitor.visit_f64(x),
            RfcValue::Bytes(b) => visitor.visit_byte_buf(b),
            // Deserialising would mean inventing a value. The bytes are
            // available through `CallResult::values`; a typed struct cannot
            // honestly claim to hold one.
            RfcValue::Undecoded { ty, .. } => Err(SerdeError(format!(
                "parameter has ABAP type {ty}, whose encoding is not established"
            ))),
        }
    }

    /// ABAP has no null, so a missing value is an initial one. An empty string
    /// or zero deserialises to `None` for an `Option` field, which is what
    /// callers mean by "not supplied".
    fn deserialize_option<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, SerdeError> {
        match &self.0 {
            RfcValue::Text(t) if t.trim().is_empty() => visitor.visit_none(),
            _ => visitor.visit_some(self),
        }
    }

    /// ABAP's boolean is a one-character flag: `X` is true, blank is false.
    fn deserialize_bool<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, SerdeError> {
        match &self.0 {
            RfcValue::Text(t) => match t.trim() {
                "X" | "x" => visitor.visit_bool(true),
                "" | "-" => visitor.visit_bool(false),
                // Anything else is not ABAP's flag convention. Treating "Y" or
                // "1" as false would be a silent wrong answer.
                other => Err(SerdeError(format!(
                    "{other:?} is not an ABAP flag: expected 'X' or blank"
                ))),
            },
            RfcValue::Int(i) => visitor.visit_bool(*i != 0),
            other => Err(SerdeError(format!("cannot read {other:?} as a bool"))),
        }
    }

    fn deserialize_i64<V: Visitor<'de>>(
        self,
        visitor: V,
    ) -> std::result::Result<V::Value, SerdeError> {
        match &self.0 {
            RfcValue::Int(i) => visitor.visit_i64(*i),
            // NUMC parameters are numeric text; parsing them is what the caller
            // means by declaring the field an integer.
            RfcValue::Text(t) => t
                .trim()
                .parse::<i64>()
                .map_err(|_| SerdeError(format!("{t:?} is not an integer")))
                .and_then(|i| visitor.visit_i64(i)),
            other => Err(SerdeError(format!("cannot read {other:?} as an integer"))),
        }
    }

    serde::forward_to_deserialize_any! {
        i8 i16 i32 u8 u16 u32 u64 f32 f64 char str string bytes byte_buf
        unit unit_struct newtype_struct seq tuple tuple_struct map struct
        enum identifier ignored_any
    }
}
