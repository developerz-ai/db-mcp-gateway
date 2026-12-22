//! A denied function called with no parentheses: `x.f` is `f(x)`.

use super::*;

/// A one-argument denied function called with no parentheses: through each
/// kind of thing before the dot, in each place an expression may stand.
fn denied_attribute_call() -> impl Strategy<Value = String> {
    let function = proptest::sample::select(vec![
        "pg_terminate_backend",
        "\"pg_cancel_backend\"",
        "PG_READ_FILE",
        "pg_ls_dir",
        "lo_unlink",
        "ts_stat",
        "setseed",
        "set_limit",
        "pg_advisory_lock",
        "http_get",
        "pg_stat_get_activity",
    ]);
    let of = proptest::sample::select(vec![
        "x.",
        "\"x\" . ",
        "x./* c */",
        "t.x.",
        "s.t.x.",
        "(x).",
        "(x.y).",
        "((x)).",
        "(1).",
        "('a'::text).",
        "($1::int).",
        "x[1].",
        "(ARRAY[1])[1].",
        "(SELECT 1).",
        "(f(x)).",
    ]);
    let place = proptest::sample::select(vec![
        "SELECT {} FROM generate_series(1, 9) AS x",
        "SELECT a, {} AS b FROM unnest(ARRAY[1]) x(y)",
        "SELECT f({}, 1) FROM x",
        "SELECT count(*) FROM x WHERE {}",
        "SELECT count(*) FILTER (WHERE {}) FROM x",
        "SELECT 1 FROM x GROUP BY {} HAVING true",
        "SELECT 1 FROM x ORDER BY {} DESC",
        "SELECT 1 FROM x JOIN t ON {}",
        "SELECT 1 FROM x, LATERAL f({}) l",
        "SELECT 1 FROM x, LATERAL (SELECT {}) l",
        "SELECT sum(1) OVER (PARTITION BY {}) FROM x",
        "SELECT CASE WHEN {} THEN 1 END FROM x",
        "SELECT ({})::text FROM x",
        "SELECT {} IS NULL FROM x",
        "SELECT ARRAY[{}], ROW({}) FROM x",
        "SELECT a FROM x UNION SELECT {} FROM x",
        "WITH w AS (SELECT {} FROM x) SELECT * FROM w",
        "EXPLAIN SELECT {} FROM x",
        "UPDATE t SET a = {} FROM x",
        "DELETE FROM t USING x WHERE {}",
        "INSERT INTO t SELECT {} FROM x",
        "INSERT INTO t VALUES (1) RETURNING {}",
    ]);
    (function, of, place)
        .prop_map(|(function, of, place)| place.replace("{}", &format!("{of}{function}")))
}

proptest! {
    /// Postgres reads `x.f` as `f(x)` wherever an expression may stand and
    /// whatever `x` is, so no spelling of one is admitted.
    #[test]
    fn a_denied_function_in_attribute_position_is_never_admitted(sql in denied_attribute_call()) {
        for access in [Access::ReadOnly, Access::ReadWrite] {
            prop_assert!(check_sql(&sql, access).is_err(), "{access:?}: {sql}");
        }
    }
}
