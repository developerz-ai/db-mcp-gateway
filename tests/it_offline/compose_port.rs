//! `common::env::parse_compose_port`: the fixtures dial the port compose
//! publishes. CI runs the stack on its default ports, where a reader that
//! always answered the default would pass every real-DB test; these pin the
//! moved-port, unset and malformed cases without touching the process env.

use std::ffi::OsString;

use crate::common::env::parse_compose_port;

#[test]
fn a_set_knob_wins_over_the_default() {
    assert_eq!(
        parse_compose_port("TARGET_MONGO_PORT", Some("21476".into()), 27018),
        21476
    );
}

#[test]
fn an_unset_knob_is_the_compose_default() {
    assert_eq!(parse_compose_port("TARGET_MONGO_PORT", None, 27018), 27018);
}

#[test]
#[should_panic(expected = "TARGET_MONGO_PORT=\"mongo\" is not a port")]
fn a_set_knob_that_is_not_a_port_panics_naming_it() {
    parse_compose_port("TARGET_MONGO_PORT", Some("mongo".into()), 27018);
}

#[test]
#[should_panic(expected = "TARGET_MONGO_PORT=\"70000\" is not a port")]
fn an_out_of_range_knob_panics() {
    parse_compose_port("TARGET_MONGO_PORT", Some("70000".into()), 27018);
}

#[cfg(unix)]
#[test]
#[should_panic(expected = "is not a port: not Unicode")]
fn a_non_unicode_knob_panics_instead_of_dialing_the_default() {
    use std::os::unix::ffi::OsStringExt;
    let raw = OsString::from_vec(vec![0x32, 0xff, 0x37]);
    parse_compose_port("TARGET_MONGO_PORT", Some(raw), 27018);
}
