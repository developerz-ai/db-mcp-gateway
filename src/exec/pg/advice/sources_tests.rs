use std::time::Instant;

use proptest::prelude::*;

use super::super::scan::Name;
use super::super::statement::tests::{SOON, at_the_cap, refused_at_mark};
use super::*;

/// What can be named at the `@` of `sql`: `called=table`, `called` alone for
/// what is no table, behind a `^` for one of a query around it.
fn read(sql: &str) -> Vec<String> {
    let sources = refused_at_mark(sql).sources;
    let shown = sources.iter().map(|source| {
        let outer = if source.outer { "^" } else { "" };
        let called = source.called.spelled();
        match &source.relation {
            Some(parts) => {
                let parts: Vec<String> = parts.iter().map(Name::spelled).collect();
                format!("{outer}{called}={}", parts.join("."))
            }
            None => format!("{outer}{called}"),
        }
    });
    shown.collect()
}

fn assert_read(cases: &[(&str, &[&str])]) {
    for (sql, sources) in cases {
        assert_eq!(read(sql), *sources, "{sql}");
    }
}

#[test]
fn relations_and_their_aliases_are_found_wherever_they_stand() {
    assert_read(&[
        ("SELECT @1", &[]),
        ("SELECT @a FROM Orders", &["orders=orders"]),
        (
            "SELECT * FROM orders o, app.users AS u WHERE @a, b",
            &["o=orders", "u=app.users"],
        ),
        (
            r#"SELECT @x FROM "Orders" "O" LEFT JOIN ONLY users u ON u.id = o.x, c"#,
            &[r#""O"="Orders""#, "u=users", "c=c"],
        ),
        (
            "SELECT * FROM (a JOIN b USING (id, k)) JOIN c ON true WHERE @x",
            &["a=a", "b=b", "c=c"],
        ),
        (
            "SELECT @x FROM (SELECT y FROM t WHERE z) s JOIN generate_series(1, n) g ON true",
            &["s", "g"],
        ),
        (
            "SELECT @x, extract(day FROM ts), trim(both from n) FROM t WHERE a IS DISTINCT FROM b",
            &["t=t"],
        ),
        ("SELECT @y FROM t x FOR UPDATE OF x", &["x=t"]),
        ("SELECT @y FROM t x FOR NO KEY UPDATE", &["x=t"]),
        ("DELETE FROM t USING u WHERE @b", &["t=t", "u=u"]),
        ("EXPLAIN (FORMAT JSON) SELECT @x FROM t", &["t=t"]),
        ("SELECT @x -- FROM y\r FROM z", &["z=z"]),
        // Behind a dot or an AS any word is a name.
        ("SELECT @x, t.values, t.order AS from FROM t", &["t=t"]),
        // What it spells is not known here.
        (r#"SELECT @x FROM U&"ord\0065rs""#, &[]),
        (r#"SELECT @x FROM app.U&"ord\0065rs" o, t"#, &["t=t"]),
    ]);
}

/// The server resolves a name in the query it stands in, then in those around
/// it: a table of any other query is no answer.
#[test]
fn only_what_can_be_named_at_the_place_is_told() {
    assert_read(&[
        // A CTE and the query that reads it see nothing of each other's.
        (
            "WITH r AS (SELECT id FROM orders) SELECT @r.total FROM r",
            &["r"],
        ),
        (
            "WITH r AS (SELECT @x FROM orders) SELECT total FROM r, users",
            &["orders=orders"],
        ),
        (
            "WITH q(a, b) AS NOT MATERIALIZED (SELECT 1 FROM t) SELECT @x FROM q z, app.q y",
            &["z", "y=app.q"],
        ),
        // Nor do a subquery in FROM and the one around it, but for LATERAL.
        ("SELECT * FROM t, (SELECT @x FROM u) s", &["u=u"]),
        (
            "SELECT * FROM t, LATERAL (SELECT @x FROM u) s, v",
            &["u=u", "^t=t"],
        ),
        // One in an expression sees out, and is not seen into.
        (
            "SELECT 1 FROM t o WHERE EXISTS (SELECT 1 FROM u WHERE @x)",
            &["u=u", "^o=t"],
        ),
        (
            "SELECT 1 FROM t WHERE a IN (SELECT 1 FROM u) AND (@x)",
            &["t=t"],
        ),
        // The nearer of one name hides the other.
        (
            "SELECT 1 FROM t x WHERE a = (SELECT 1 FROM u x WHERE @b)",
            &["x=u"],
        ),
        // Each branch reads its own, and what sorts them all reads none.
        ("SELECT a FROM t UNION SELECT @b FROM u", &["u=u"]),
        ("SELECT @a FROM t UNION SELECT b FROM u", &["t=t"]),
        ("SELECT a FROM t UNION SELECT b FROM u ORDER BY @c", &[]),
        // A join's condition knows no table behind it, nor does USING take
        // the name of one table's column.
        (
            "SELECT 1 FROM a JOIN b ON (@x) JOIN c ON true",
            &["a=a", "b=b"],
        ),
        ("SELECT 1 FROM a JOIN b USING (@x)", &[]),
        // The table written and those read for it.
        ("INSERT INTO t (@a) SELECT b FROM u", &["t=t"]),
        ("INSERT INTO t (a) SELECT @b FROM u", &["u=u"]),
        ("INSERT INTO t (a) VALUES (@b)", &[]),
        (
            "INSERT INTO t SELECT 1 FROM u ON CONFLICT DO UPDATE SET @a = 1",
            &["t=t"],
        ),
        ("INSERT INTO t SELECT 1 FROM u RETURNING @a", &["t=t"]),
        ("UPDATE t SET @a = 1", &["t=t"]),
        ("UPDATE t SET @a = 1 FROM u WHERE b", &["t=t"]),
        (
            "WITH gone AS (DELETE FROM t RETURNING @id) SELECT * FROM gone",
            &["t=t"],
        ),
    ]);
}

/// A CTE hides a table of its name from what stands behind it, not from its
/// own body.
#[test]
fn a_cte_is_told_from_the_table_of_its_name() {
    assert_read(&[
        (
            "WITH orders AS (SELECT @x FROM orders) SELECT * FROM orders",
            &["orders=orders"],
        ),
        (
            "WITH orders AS (SELECT 1 FROM orders) SELECT @x FROM orders",
            &["orders"],
        ),
        (
            "WITH a AS (SELECT 1), b AS (SELECT @x FROM a) SELECT 1",
            &["a"],
        ),
        (
            "WITH RECURSIVE t AS (SELECT 1 UNION ALL SELECT @x FROM t) SELECT 1",
            &["t"],
        ),
        // One of a subquery is known in that subquery alone.
        (
            "SELECT (WITH t AS (SELECT 1) SELECT 1 FROM t), @x FROM t",
            &["t=t"],
        ),
    ]);
}

/// As many relations, or CTEs, as a statement at the guard's length cap has
/// room for: compared pair by pair they took a worker seconds in any build.
#[test]
fn the_longest_from_list_is_read_soon() {
    let ctes = "a AS (SELECT 1 FROM t), ".repeat(2_000);
    for sql in [
        at_the_cap("SELECT @x FROM t", ""),
        at_the_cap(&format!("WITH {ctes} b AS (SELECT 1) SELECT @x FROM t"), ""),
    ] {
        let started = Instant::now();
        let read = refused_at_mark(&sql);
        let took = started.elapsed();
        println!("{} bytes read in {took:?}", sql.len());
        assert!(took < SOON, "{took:?}");
        assert_eq!(read.sources.len(), MAX_SOURCES);
    }
}

proptest! {
    /// Whatever the server refused is read to its end.
    #[test]
    fn any_statement_is_read(
        words in prop::collection::vec(prop::sample::select(vec![
            "select", "from", "join", "using", "with", "recursive", "as", "not", "materialized",
            "in", "update", "insert", "into", "values", "union", "order", "returning", "delete",
            "lateral", "t", "\"T\"", "U&\"t\"", ".", ",", "(", ")", "=", ":", "$1", "'x'",
        ]), 0..30),
        position in 0..80usize,
    ) {
        let read = Statement::read(&words.join(" "), position);
        prop_assert!(read.sources.len() <= MAX_SOURCES);
        read.names_output("t");
        for at in 0..read.tokens.len() {
            read.operands(at);
            read.arguments(at);
        }
    }
}
