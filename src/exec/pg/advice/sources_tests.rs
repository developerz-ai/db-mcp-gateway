use std::time::Instant;

use proptest::prelude::*;

use super::super::statement::tests::{SOON, at_the_cap};
use super::*;

/// `table=alias` per source, then the derived names.
fn read(sql: &str) -> (Vec<String>, Vec<String>) {
    let read = Statement::read(sql);
    let sources = read.sources.iter().map(|source| {
        let alias = source.alias.as_ref().map(|alias| format!("={alias}"));
        format!("{}{}", source.parts.join("."), alias.unwrap_or_default())
    });
    (sources.collect(), read.derived.clone())
}

#[test]
fn relations_and_their_aliases_are_found_wherever_they_stand() {
    for (sql, sources, derived) in [
        ("SELECT 1", vec![], vec![]),
        ("SELECT a FROM Orders", vec!["orders"], vec![]),
        (
            "SELECT * FROM orders o, app.users AS u WHERE a, b",
            vec!["orders=o", "app.users=u"],
            vec![],
        ),
        (
            r#"SELECT * FROM "Orders" "O" LEFT JOIN ONLY users u ON u.id = o.x, c"#,
            vec!["Orders=O", "users=u", "c"],
            vec![],
        ),
        (
            "SELECT * FROM (a JOIN b USING (id, k)) JOIN c ON true WHERE x IN (SELECT y FROM d)",
            vec!["a", "b", "c", "d"],
            vec![],
        ),
        (
            "SELECT * FROM (SELECT x, y FROM t WHERE z) s JOIN generate_series(1, n) g ON true",
            vec!["t"],
            vec!["s", "g"],
        ),
        (
            "WITH r AS (SELECT * FROM t), q(a, b) AS NOT MATERIALIZED (SELECT 1) \
             SELECT * FROM r, q, app.r",
            vec!["t", "app.r"],
            vec!["r", "q"],
        ),
        (
            "SELECT extract(day FROM ts), trim(both from n) FROM t WHERE a IS DISTINCT FROM b",
            vec!["t"],
            vec![],
        ),
        ("SELECT * FROM t x FOR UPDATE OF x", vec!["t=x"], vec![]),
        ("UPDATE t SET a = 1 FROM u WHERE b", vec!["t", "u"], vec![]),
        (
            "INSERT INTO t (a, b) SELECT c, d FROM u ON CONFLICT DO UPDATE SET a = 1",
            vec!["t", "u"],
            vec![],
        ),
        ("DELETE FROM t USING u WHERE b", vec!["t", "u"], vec![]),
        (
            "WITH gone AS (DELETE FROM t RETURNING id) SELECT * FROM gone",
            vec!["t"],
            vec!["gone"],
        ),
        ("EXPLAIN (FORMAT JSON) SELECT * FROM t", vec!["t"], vec![]),
        (
            "SELECT 1 -- FROM x\n UNION SELECT 'from y' FROM z",
            vec!["z"],
            vec![],
        ),
    ] {
        let (got, got_derived) = read(sql);
        assert_eq!(got, sources, "{sql}");
        assert_eq!(got_derived, derived, "{sql}");
    }
}

/// As many relations, or CTEs, as a statement at the guard's length cap has
/// room for: compared pair by pair they took a worker seconds in any build.
#[test]
fn the_longest_from_list_is_read_soon() {
    let ctes = "a AS (SELECT 1 FROM t), ".repeat(2_000);
    for sql in [
        at_the_cap("SELECT 1 FROM t", ""),
        at_the_cap(&format!("WITH {ctes} b AS (SELECT 1) SELECT 1 FROM t"), ""),
    ] {
        let started = Instant::now();
        let read = Statement::read(&sql);
        assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
        assert_eq!(read.sources.len(), MAX_SOURCES);
        assert!(read.derived.len() <= MAX_TAKEN_IN);
    }
}

proptest! {
    /// Whatever the server refused is read to its end.
    #[test]
    fn any_statement_is_read(
        words in prop::collection::vec(prop::sample::select(vec![
            "select", "from", "join", "using", "with", "as", "not", "materialized", "in",
            "update", "into", "delete", "t", "\"T\"", ".", ",", "(", ")", "=", "$1", "'x'",
        ]), 0..30),
        at in 0..40usize,
    ) {
        let read = Statement::read(&words.join(" "));
        prop_assert!(read.sources.len() <= MAX_SOURCES);
        read.operands(at.min(read.tokens.len()));
    }
}
