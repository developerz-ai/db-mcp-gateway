use super::*;

#[test]
fn unlisted_codes_fall_back_to_class_then_generic_wording() {
    assert_eq!(wording("22999", None), "data exception");
    assert_eq!(
        wording("P0999", None),
        "error raised by a database function"
    );
    assert_eq!(wording("F0000", None), UNKNOWN);
    assert_eq!(wording("", None), UNKNOWN);
}

/// A SQLSTATE that says nothing of the cause, and the functions each cause is
/// raised by on 15 and on 18.
#[test]
fn one_sqlstate_is_worded_by_what_raised_it() {
    for (sqlstate, routines, says) in [
        (
            "22P05",
            vec!["json_ereport_error", "json_errsave_error"],
            "a JSON value holds an escape",
        ),
        (
            "22P05",
            vec!["report_untranslatable_char"],
            "character cannot be converted between encodings",
        ),
        (
            "22023",
            vec!["elements_worker_jsonb", "elements_scalar", "alen_scalar"],
            "not an array",
        ),
        (
            "22023",
            vec!["jsonb_object_keys", "okeys_scalar", "each_worker_jsonb"],
            "not an object",
        ),
        ("22023", vec!["cannotCastJsonbValue"], "of another type"),
        (
            "22023",
            vec!["DecodeTimezoneName", "timestamptz_zone", "timetz_zone"],
            "time zone name",
        ),
        ("22023", vec!["parse_re_flags"], "invalid parameter value"),
    ] {
        for routine in routines {
            let told = wording(sqlstate, Some(routine));
            assert!(told.contains(says), "{sqlstate} {routine}: {told}");
        }
    }
}

/// A hint is cut at 512 characters.
#[test]
fn all_advice_fits_a_hint() {
    for raised in RAISED {
        let length = raised.advice.map_or(0, |advice| advice.chars().count());
        assert!(length <= 512, "{}: {length}", raised.wording);
    }
}

/// An agent that leaves a backslash unescaped in its JSON sends another
/// character in its place.
#[test]
fn advice_holds_no_backslash() {
    let advised = RAISED.iter().filter_map(|raised| raised.advice);
    assert_eq!(advised.filter(|advice| advice.contains('\\')).count(), 0);
}
