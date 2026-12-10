//! serde mapping tests. These need no live system: they pin the conversion
//! rules between Rust types and ABAP parameter conventions.

use erpl_proto::ser::{to_params, SerdeError};
use erpl_proto::RfcValue;
use serde::Serialize;

#[derive(Serialize)]
struct Simple {
    requtext: String,
    count: i32,
}

#[test]
fn upper_cases_field_names_for_abap() {
    let params = to_params(&Simple {
        requtext: "hello".into(),
        count: 7,
    })
    .expect("to_params");

    assert_eq!(params.len(), 2);
    assert_eq!(params[0].0, "REQUTEXT");
    assert_eq!(params[0].1, RfcValue::Text("hello".into()));
    assert_eq!(params[1].0, "COUNT");
    assert_eq!(params[1].1, RfcValue::Int(7));
}

#[derive(Serialize)]
struct Flags {
    active: bool,
    disabled: bool,
}

/// ABAP's boolean convention is a one-character flag, not `true`/`false`.
#[test]
fn maps_bool_to_the_abap_flag_convention() {
    let params = to_params(&Flags {
        active: true,
        disabled: false,
    })
    .expect("to_params");
    assert_eq!(params[0].1, RfcValue::Text("X".into()));
    assert_eq!(params[1].1, RfcValue::Text(" ".into()));
}

#[derive(Serialize)]
struct Optional {
    given: Option<String>,
    missing: Option<String>,
}

#[test]
fn maps_none_to_an_initial_value() {
    let params = to_params(&Optional {
        given: Some("here".into()),
        missing: None,
    })
    .expect("to_params");
    assert_eq!(params[0].1, RfcValue::Text("here".into()));
    assert_eq!(params[1].1, RfcValue::Text(String::new()));
}

#[derive(Serialize)]
struct Numbers {
    small: u8,
    negative: i64,
    ratio: f64,
}

#[test]
fn maps_numeric_types() {
    let params = to_params(&Numbers {
        small: 255,
        negative: -42,
        ratio: 1.5,
    })
    .expect("to_params");
    assert_eq!(params[0].1, RfcValue::Int(255));
    assert_eq!(params[1].1, RfcValue::Int(-42));
    assert_eq!(params[2].1, RfcValue::Float(1.5));
}

#[derive(Serialize)]
struct Nested {
    inner: Inner,
}
#[derive(Serialize)]
struct Inner {
    field: String,
}

/// An RFC parameter list is flat. A nested struct must be refused with a
/// message that says why, not encoded into something invented.
#[test]
fn rejects_a_nested_struct_with_a_clear_message() {
    let err = to_params(&Nested {
        inner: Inner {
            field: "x".into(),
        },
    })
    .unwrap_err();
    let text = err.to_string();
    assert!(text.contains("nested struct"), "unhelpful message: {text}");
}

#[test]
fn rejects_a_non_struct_at_the_top_level() {
    let err = to_params(&42i32).unwrap_err();
    assert!(
        err.to_string().contains("must be a struct"),
        "unhelpful message: {err}"
    );
}

#[derive(Serialize)]
struct WithSeq {
    items: Vec<String>,
}

#[test]
fn rejects_a_sequence_parameter() {
    let err = to_params(&WithSeq {
        items: vec!["a".into()],
    })
    .unwrap_err();
    assert!(err.to_string().contains("sequence"), "got: {err}");
}

#[derive(Serialize)]
enum Mode {
    Read,
}
#[derive(Serialize)]
struct WithEnum {
    mode: Mode,
}

/// A fieldless enum is a good fit for ABAP's short code fields.
#[test]
fn maps_a_fieldless_enum_variant_to_its_name() {
    let params = to_params(&WithEnum { mode: Mode::Read }).expect("to_params");
    assert_eq!(params[0].1, RfcValue::Text("Read".into()));
}

#[test]
fn serde_error_is_a_std_error() {
    fn assert_error<E: std::error::Error>(_: &E) {}
    assert_error(&SerdeError("x".into()));
}

// -- deserialization conventions --------------------------------------------

use erpl_proto::ser::from_result;
use erpl_proto::CallResult;
use serde::Deserialize;

fn result_with(values: Vec<(&str, RfcValue)>) -> CallResult {
    CallResult {
        params: values
            .iter()
            .map(|(k, v)| {
                (
                    k.to_string(),
                    match v {
                        RfcValue::Text(t) => t.clone(),
                        RfcValue::Int(i) => i.to_string(),
                        other => format!("{other:?}"),
                    },
                )
            })
            .collect(),
        values: values
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
        tables: Vec::new(),
        deep: Vec::new(),
        deep_tree: Vec::new(),
    }
}

#[derive(Deserialize, Debug)]
struct Decoded {
    text: String,
    number: i64,
}

#[test]
fn deserializes_case_insensitively() {
    let decoded: Decoded = from_result(&result_with(vec![
        ("TEXT", RfcValue::Text("value  ".into())),
        ("NUMBER", RfcValue::Int(7)),
    ]))
    .expect("from_result");
    assert_eq!(decoded.text, "value", "padding should be trimmed");
    assert_eq!(decoded.number, 7);
}

#[derive(Deserialize, Debug)]
struct Flag {
    enabled: bool,
}

#[test]
fn deserializes_the_abap_flag_convention() {
    let yes: Flag = from_result(&result_with(vec![("ENABLED", RfcValue::Text("X".into()))]))
        .expect("X is true");
    assert!(yes.enabled);

    let no: Flag = from_result(&result_with(vec![("ENABLED", RfcValue::Text(" ".into()))]))
        .expect("blank is false");
    assert!(!no.enabled);
}

/// A value that is not ABAP's flag convention must be an error. Treating "Y"
/// as false would be a silent wrong answer.
#[test]
fn rejects_a_value_that_is_not_an_abap_flag() {
    for bad in ["Y", "1", "TRUE", "N"] {
        let result: Result<Flag, _> =
            from_result(&result_with(vec![("ENABLED", RfcValue::Text(bad.into()))]));
        assert!(result.is_err(), "{bad:?} should not deserialize as a bool");
    }
}

#[derive(Deserialize, Debug)]
struct MaybeText {
    value: Option<String>,
}

#[test]
fn maps_a_blank_value_to_none() {
    let blank: MaybeText =
        from_result(&result_with(vec![("VALUE", RfcValue::Text("   ".into()))])).expect("blank");
    assert_eq!(blank.value, None);

    let set: MaybeText =
        from_result(&result_with(vec![("VALUE", RfcValue::Text("here".into()))])).expect("set");
    assert_eq!(set.value.as_deref(), Some("here"));
}

/// NUMC parameters are numeric text; a caller declaring the field an integer
/// means it should be parsed.
#[test]
fn parses_numeric_text_into_an_integer_field() {
    let decoded: Decoded = from_result(&result_with(vec![
        ("TEXT", RfcValue::Text("x".into())),
        ("NUMBER", RfcValue::Text(" 42 ".into())),
    ]))
    .expect("from_result");
    assert_eq!(decoded.number, 42);
}

#[test]
fn reports_non_numeric_text_in_an_integer_field() {
    let result: Result<Decoded, _> = from_result(&result_with(vec![
        ("TEXT", RfcValue::Text("x".into())),
        ("NUMBER", RfcValue::Text("not a number".into())),
    ]));
    assert!(result.is_err());
}
