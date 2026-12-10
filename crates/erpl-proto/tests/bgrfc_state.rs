//! The server's unit-state codes and what the reference reports for each
//! (spec BGR-14). Every row is a measured pair: the wire `STATE` value a4h sent
//! and the `RFC_UNIT_STATE` SAP's SDK returned for the same check.
use erpl_proto::bgrfc::UnitState;

#[test]
fn every_measured_wire_code_maps_to_the_reference_state() {
    let measured = [
        (22_206, UnitState::NotFound), // issued, never shipped; or an id never issued
        (22_202, UnitState::Committed), // after a ship, T or Q, locked or not
        (22_203, UnitState::Confirmed), // after a confirm
        (22_208, UnitState::RolledBack), // its call failed during the ship
    ];
    for (code, state) in measured {
        assert_eq!(UnitState::from_wire(code), state, "STATE {code}");
    }
}

#[test]
fn an_unmeasured_code_is_kept_not_guessed() {
    // The reference's IN_PROCESS was never provoked, so no code means it yet.
    for code in [0, 1, 2, 22_201, 22_204, 22_205, 22_207] {
        assert_eq!(UnitState::from_wire(code), UnitState::Unknown(code));
    }
}

#[test]
fn only_a_committed_or_confirmed_unit_counts_as_accepted() {
    assert!(UnitState::from_wire(22_202).is_accepted());
    assert!(UnitState::from_wire(22_203).is_accepted());
    assert!(!UnitState::from_wire(22_206).is_accepted());
    assert!(!UnitState::from_wire(22_208).is_accepted());
    assert!(!UnitState::Unknown(22_204).is_accepted());
}

#[test]
fn the_variants_keep_the_reference_enum_numbers() {
    // A binding exposes these as PyRFC's `UnitState` values (RFC_UNIT_STATE).
    assert_eq!(UnitState::NotFound.reference_value(), Some(0));
    assert_eq!(UnitState::InProcess.reference_value(), Some(1));
    assert_eq!(UnitState::Committed.reference_value(), Some(2));
    assert_eq!(UnitState::RolledBack.reference_value(), Some(3));
    assert_eq!(UnitState::Confirmed.reference_value(), Some(4));
    assert_eq!(UnitState::Unknown(22_204).reference_value(), None);
}

#[test]
fn a_unit_id_round_trips_through_its_hex_form() {
    use erpl_proto::bgrfc::{parse_unit_id, BackgroundUnit};
    let id = parse_unit_id("0242AC1100021FE1B9E3BE9D1B08606A").expect("valid");
    assert_eq!(id[0], 0x02);
    assert_eq!(id[15], 0x6a);
    assert_eq!(
        BackgroundUnit::from_id(id).id(),
        "0242AC1100021FE1B9E3BE9D1B08606A"
    );
    assert_eq!(
        parse_unit_id("0242ac1100021fe1b9e3be9d1b08606a").expect("lower case"),
        id
    );
}

#[test]
fn a_malformed_unit_id_is_refused() {
    use erpl_proto::bgrfc::parse_unit_id;
    for bad in [
        "",
        "0242AC11",
        "+242AC1100021FE1B9E3BE9D1B08606A",
        "0242AC1100021FE1B9E3BE9D1B08606G",
        "0242AC1100021FE1B9E3BE9D1B08606A00",
        "AC1100030D706B040371001B",
        "0242AC1100021FE1B9E3BE9D1B0860ä",
    ] {
        assert!(parse_unit_id(bad).is_err(), "{bad:?}");
    }
}
