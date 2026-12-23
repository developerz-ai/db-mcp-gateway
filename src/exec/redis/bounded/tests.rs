//! The argv rewrites: every range and count ends up at most `cap` elements,
//! and the semantics of an already-small request are kept.

use super::rewrite::*;

fn argv(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn a_range_from_the_front_needs_no_length() {
    assert_eq!(bounded_without_length(0, 999_999, 11), Some((0, 10)));
    assert_eq!(
        bounded_without_length(5, 7, 11),
        Some((5, 7)),
        "a small range is kept"
    );
    assert_eq!(
        bounded_without_length(7, 5, 11),
        Some((1, 0)),
        "an empty range stays empty"
    );
    // `0 -1`, the usual way to ask for everything.
    assert_eq!(bounded_without_length(0, -1, 11), Some((0, 10)));
    assert_eq!(
        bounded_without_length(i64::MAX - 1, i64::MAX, 11),
        Some((i64::MAX - 1, i64::MAX))
    );
}

#[test]
fn a_short_tail_needs_no_length_and_a_long_one_does() {
    assert_eq!(bounded_without_length(-3, -1, 11), Some((-3, -1)));
    assert_eq!(bounded_without_length(-1, -5, 11), Some((1, 0)));
    // Past the cap, or past what is read in one go: where it starts in a
    // collection shorter than the tail is the length's to say.
    assert_eq!(bounded_without_length(-50, -1, 11), None);
    assert_eq!(bounded_without_length(-500, -1, 1_001), None);
    assert_eq!(bounded_without_length(0, -2, 11), None);
    assert_eq!(bounded_without_length(-3, 10, 11), None);
    assert_eq!(bounded_without_length(3, i64::MIN, 11), None);
    assert_eq!(bounded_without_length(i64::MIN, -1, 11), None);
}

#[test]
fn an_index_from_the_end_resolves_against_the_length() {
    // `0 -2` on a million elements → the first 11.
    assert_eq!(bounded_indices(0, -2, 1_000_000, 11), (0, 10));
    // The last three of ten.
    assert_eq!(bounded_indices(-3, -1, 10, 11), (7, 9));
    // A negative start past the front clamps to 0, like Redis.
    assert_eq!(bounded_indices(-50, -1, 10, 4), (0, 3));
    // Empty collection or inverted range → empty.
    assert_eq!(bounded_indices(0, -1, 0, 11), (1, 0));
    assert_eq!(bounded_indices(-1, -5, 10, 11), (1, 0));
}

#[test]
fn the_last_of_a_repeated_option_counts() {
    let args = argv(&["z", "0", "9", "LIMIT", "0", "3", "limit", "5", "7"]);
    assert_eq!(last_value(&args, "LIMIT", 2), Some(7));
    assert_eq!(last_value(&args, "COUNT", 1), None);
    assert_eq!(
        last_value(&argv(&["s", "-", "+", "COUNT"]), "COUNT", 1),
        None
    );
}

#[test]
fn score_and_lex_ranges_get_a_limit() {
    assert_eq!(
        with_limit(&argv(&["z", "-inf", "+inf", "WITHSCORES"]), 11),
        argv(&["z", "-inf", "+inf", "WITHSCORES", "LIMIT", "0", "11"])
    );
    // A negative count is Redis' "all": clamped.
    assert_eq!(
        with_limit(&argv(&["z", "0", "9", "limit", "5", "-1"]), 11),
        argv(&["z", "0", "9", "limit", "5", "11"])
    );
    assert_eq!(
        with_limit(&argv(&["z", "0", "9", "LIMIT", "0", "999999"]), 11)[5],
        "11"
    );
    // A smaller count is kept.
    assert_eq!(
        with_limit(&argv(&["z", "[a", "[z", "LIMIT", "2", "3"]), 11)[5],
        "3"
    );
    // A min/max that reads "LIMIT" is a bound, not the option.
    assert_eq!(
        with_limit(&argv(&["LIMIT", "[LIMIT", "+"]), 11),
        argv(&["LIMIT", "[LIMIT", "+", "LIMIT", "0", "11"])
    );
}

#[test]
fn stream_ranges_get_a_count() {
    assert_eq!(
        with_count(&argv(&["s", "-", "+"]), 11),
        argv(&["s", "-", "+", "COUNT", "11"])
    );
    assert_eq!(
        with_count(&argv(&["s", "-", "+", "COUNT", "500"]), 11)[4],
        "11"
    );
    assert_eq!(
        with_count(&argv(&["s", "-", "+", "count", "4"]), 11)[4],
        "4"
    );
}

#[test]
fn lpos_count_zero_means_all_and_is_clamped_and_maxlen_is_bounded() {
    let out = lpos_bounded(&argv(&["l", "x", "COUNT", "0"]), 11);
    assert_eq!(out[3], "11");
    assert_eq!(out[4..], argv(&["MAXLEN", &LPOS_MAX_SCAN.to_string()]));
    let out = lpos_bounded(&argv(&["l", "x", "COUNT", "3", "MAXLEN", "0"]), 11);
    assert_eq!(
        out,
        argv(&["l", "x", "COUNT", "3", "MAXLEN", &LPOS_MAX_SCAN.to_string()])
    );
    let out = lpos_bounded(&argv(&["l", "x", "MAXLEN", "50"]), 11);
    assert_eq!(
        out,
        argv(&["l", "x", "MAXLEN", "50"]),
        "single answer, small scan"
    );
}

#[test]
fn random_counts_keep_their_sign_but_not_their_size() {
    assert_eq!(random_count(&argv(&["s", "-2000000000"]), 11)[1], "-11");
    assert_eq!(random_count(&argv(&["s", "2000000000"]), 11)[1], "11");
    assert_eq!(random_count(&argv(&["s", "-3"]), 11)[1], "-3");
    assert_eq!(random_count(&argv(&["s"]), 11), argv(&["s"]));
    assert_eq!(
        random_count(&argv(&["h", &i64::MIN.to_string(), "WITHVALUES"]), 11),
        argv(&["h", "-11", "WITHVALUES"])
    );
}

#[test]
fn getrange_length_follows_redis_arithmetic() {
    assert_eq!(getrange_len(100, 0, -1), 100);
    assert_eq!(getrange_len(100, 0, 9), 10);
    assert_eq!(getrange_len(100, -10, -1), 10);
    assert_eq!(getrange_len(100, 50, 10), 0);
    assert_eq!(getrange_len(100, 0, i64::MAX), 100);
    assert_eq!(getrange_len(0, 0, -1), 0);
}

#[test]
fn the_fitting_prefix_stops_before_the_budget_overflows() {
    assert_eq!(fitting_prefix(&[10, 20, 30], 30), 2);
    assert_eq!(fitting_prefix(&[10, 20, 30], 60), 3);
    assert_eq!(fitting_prefix(&[100], 30), 0);
    assert_eq!(fitting_prefix(&[], 30), 0);
}
