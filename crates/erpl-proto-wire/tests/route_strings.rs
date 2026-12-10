//! Route-string parsing and NI_ROUTE encoding (spec 11-saprouter.md).

use erpl_proto_wire::router::{build_ni_route, is_pong, parse_route, Hop, RouteError, NI_ROUTE};

#[test]
fn parses_a_single_router() {
    let hops = parse_route("/H/router.example.com").expect("parse");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].host, "router.example.com");
    // A hop with no service defaults to the conventional router port, which is
    // what makes the common /H/router form work.
    assert_eq!(hops[0].service, "3299");
    assert_eq!(hops[0].password, "");
}

#[test]
fn parses_host_service_and_password() {
    let hops = parse_route("/H/r1/S/3299/P/secret").expect("parse");
    assert_eq!(hops.len(), 1);
    assert_eq!(hops[0].service, "3299");
    assert_eq!(hops[0].password, "secret");
}

#[test]
fn parses_a_chain_of_routers() {
    let hops = parse_route("/H/r1/S/3299/H/r2/S/3298/P/pw/H/target/S/3300").expect("parse");
    assert_eq!(hops.len(), 3);
    assert_eq!((hops[0].host.as_str(), hops[0].service.as_str()), ("r1", "3299"));
    assert_eq!((hops[1].host.as_str(), hops[1].service.as_str()), ("r2", "3298"));
    assert_eq!(hops[1].password, "pw");
    assert_eq!((hops[2].host.as_str(), hops[2].service.as_str()), ("target", "3300"));
    assert_eq!(hops[2].password, "");
}

/// `/W/` is the older spelling of the password segment.
#[test]
fn accepts_the_legacy_password_segment() {
    let hops = parse_route("/H/r1/W/old").expect("parse");
    assert_eq!(hops[0].password, "old");
}

#[test]
fn rejects_malformed_routes() {
    assert!(matches!(parse_route(""), Err(RouteError::Empty)));
    assert!(matches!(parse_route("router"), Err(RouteError::Malformed(_))));
    assert!(matches!(parse_route("/S/3299"), Err(RouteError::Malformed(_))));
    assert!(matches!(parse_route("/H/"), Err(RouteError::MissingValue("H"))));
    assert!(matches!(parse_route("/H/r1/X/y"), Err(RouteError::Malformed(_))));
}

/// The encoding must match what the reference implementation sends, byte for
/// byte. Captured from libsapnwrfc routing to A4H through a live SAProuter.
#[test]
fn encodes_the_captured_route_request() {
    let hops = vec![
        Hop::new("172.17.0.2", "3299"),
        Hop::new("172.17.0.2", "3300"),
    ];
    let request = build_ni_route(&hops).expect("build");

    let expected: Vec<u8> = {
        let mut v = Vec::new();
        v.extend_from_slice(b"NI_ROUTE\0");
        v.push(0x02); // route version
        v.push(0x28); // NI version 40
        v.push(0x02); // two entries
        v.extend_from_slice(&1u32.to_be_bytes()); // one entry after the first
        v.extend_from_slice(&0x22u32.to_be_bytes()); // 34 bytes of route data
        v.extend_from_slice(&0x11u32.to_be_bytes()); // first entry is 17 bytes
        v.extend_from_slice(b"172.17.0.2\0" as &[u8]);
        v.extend_from_slice(b"3299\0");
        v.push(0);
        v.extend_from_slice(b"172.17.0.2\0" as &[u8]);
        v.extend_from_slice(b"3300\0");
        v.push(0);
        v
    };

    assert_eq!(request, expected, "does not match the captured request");
    assert_eq!(request.len(), 58, "the captured frame was 58 bytes");
}

/// Header counts must follow the route, not be fixed.
#[test]
fn header_counts_scale_with_the_route() {
    let hops = vec![
        Hop::new("a", "1"),
        Hop::new("bb", "22"),
        Hop::new("ccc", "333"),
    ];
    let request = build_ni_route(&hops).expect("build");
    assert_eq!(request[NI_ROUTE.len() + 2], 3, "three entries");
    let rest = u32::from_be_bytes([request[12], request[13], request[14], request[15]]);
    assert_eq!(rest, 2, "two entries after the first");

    let total = u32::from_be_bytes([request[16], request[17], request[18], request[19]]) as usize;
    // "a\0" + "1\0" + "\0" = 5, "bb\0" + "22\0" + "\0" = 7, "ccc\0" + "333\0" + "\0" = 9
    assert_eq!(total, 5 + 7 + 9);
    let first = u32::from_be_bytes([request[20], request[21], request[22], request[23]]) as usize;
    assert_eq!(first, 5, "offset of the remainder is the first entry's length");
}

/// A route with only a destination means no router at all.
#[test]
fn refuses_a_route_with_no_router() {
    assert!(build_ni_route(&[Hop::new("only", "3300")]).is_err());
    assert!(build_ni_route(&[]).is_err());
}

#[test]
fn recognises_the_success_reply() {
    assert!(is_pong(b"NI_PONG\0"));
    assert!(!is_pong(b"NI_RTERR"));
    assert!(!is_pong(b""));
}
