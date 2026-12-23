use std::time::Instant;

use proptest::prelude::*;

use super::super::scan::Name;
use super::super::statement::tests::{SOON, at_the_cap, refused_at_mark};
use super::*;

/// What can be named at the `@` of `sql`: `called=table`, or `called` alone for
/// what is no table.
fn read(sql: &str) -> Vec<String> {
    let sources = refused_at_mark(sql).sources;
    let shown = sources.iter().map(|source| {
        let called = source.called.spelled();
        match &source.relation {
            Some(parts) => {
                let parts: Vec<String> = parts.iter().map(Name::spelled).collect();
                format!("{called}={}", parts.join("."))
            }
            None => called,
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
fn the_tables_of_a_plain_query_are_told() {
    assert_read(&[
        ("SELECT @a FROM Orders", &["orders=orders"]),
        ("SELECT @a FROM orders;", &["orders=orders"]),
        (
            "SELECT * FROM orders o, app.users AS u WHERE (@a), b",
            &["o=orders", "u=app.users"],
        ),
        (
            r#"SELECT @x FROM "Orders" "O" LEFT OUTER JOIN ONLY users u ON u.id = o.x, c"#,
            &[r#""O"="Orders""#, "u=users", "c=c"],
        ),
        (
            "SELECT * FROM a JOIN b USING (id, k) CROSS JOIN c NATURAL LEFT JOIN d ORDER BY @x",
            &["a=a", "b=b", "c=c", "d=d"],
        ),
        (
            "SELECT @x FROM (SELECT y FROM t WHERE z) s JOIN generate_series(1, n) AS g (i) ON true",
            &["s", "g"],
        ),
        (
            "SELECT @x, extract(day FROM ts) FROM t WHERE a IS DISTINCT FROM b FOR UPDATE",
            &["t=t"],
        ),
        (
            "SELECT @x FROM t, generate_series(1, 3)",
            &["t=t", "generate_series"],
        ),
        ("EXPLAIN (FORMAT JSON) SELECT @x FROM t", &["t=t"]),
        ("SELECT @x -- FROM y\r FROM z", &["z=z"]),
        // Behind a dot or an AS any word is a name.
        ("SELECT @x, t.values, t.union AS from FROM t", &["t=t"]),
        ("UPDATE ONLY t x SET @a = 1 WHERE b RETURNING c", &["x=t"]),
        ("DELETE FROM t WHERE @a", &["t=t"]),
        ("DELETE FROM t USING u WHERE @a", &["t=t", "u=u"]),
        ("INSERT INTO t AS x (a, @b) SELECT c FROM u", &["x=t"]),
    ]);
}

/// Of the query around the place alone, and in a join's condition of what is
/// joined there.
#[test]
fn only_what_can_be_named_at_the_place_is_told() {
    assert_read(&[
        (
            "WITH r AS (SELECT id FROM orders) SELECT @r.total FROM r",
            &["r"],
        ),
        (
            "WITH r AS (SELECT @x FROM orders) SELECT total FROM r, users",
            &["orders=orders"],
        ),
        ("SELECT * FROM t, (SELECT @x FROM u) s", &["u=u"]),
        (
            "SELECT 1 FROM t o WHERE EXISTS (SELECT 1 FROM u WHERE @x)",
            &["u=u"],
        ),
        (
            "SELECT 1 FROM t WHERE a IN (SELECT 1 FROM u) AND (@x)",
            &["t=t"],
        ),
        (
            "SELECT id FROM a UNION ALL (SELECT @a.typo FROM b)",
            &["b=b"],
        ),
        (
            "SELECT 1 FROM a JOIN b ON left(x, 1) = (@y) JOIN c ON true",
            &["a=a", "b=b"],
        ),
        ("SELECT 1 FROM a, b JOIN c ON @x", &["b=b", "c=c"]),
        (
            "SELECT 1 FROM a, b JOIN c ON y WHERE @x",
            &["a=a", "b=b", "c=c"],
        ),
        // The table updated is one of those its WHERE can name.
        (
            "UPDATE t SET v = u.v FROM u JOIN w ON y WHERE @t.typo = u.id",
            &["t=t", "u=u", "w=w"],
        ),
        (
            "UPDATE t SET v = u.v FROM u JOIN w ON @y WHERE z",
            &["u=u", "w=w"],
        ),
    ]);
}

/// Each of these reads something, or can: a guess would be wrong for one that
/// looks like it.
#[test]
fn what_is_not_certain_is_left_out() {
    let nothing: &[&str] = &[];
    for sql in [
        "SELECT @1",
        "SELECT a FROM t UNION SELECT @b FROM u",
        "SELECT @a FROM t EXCEPT SELECT b FROM u",
        "SELECT a FROM t UNION SELECT b FROM u ORDER BY @c",
        "(SELECT a FROM t) UNION (SELECT b FROM u) ORDER BY @c",
        // What a join in parentheses hides depends on what stands behind it.
        "SELECT @a.typo FROM (a JOIN b ON true) AS j",
        "SELECT 1 FROM (a JOIN b ON @x) JOIN c ON true",
        "SELECT 1 FROM a JOIN b JOIN c ON @x ON y",
        "SELECT 1 FROM a JOIN b USING (@x)",
        "SELECT 1 FROM a, unnest(@x)",
        "SELECT 1 FROM app.t, crm.t WHERE @t.x",
        // Its columns go by other names.
        "SELECT @x FROM t AS t (a, b)",
        "SELECT @x FROM t TABLESAMPLE SYSTEM (1)",
        "SELECT @x FROM unnest(a) WITH ORDINALITY AS t (a, b)",
        r#"SELECT @x FROM U&"ord\0065rs""#,
        r#"SELECT @x FROM app.U&"ord\0065rs" o, t"#,
        // The column assigned to, or a value of any table's.
        "UPDATE t SET @a = 1 FROM u WHERE b",
        "INSERT INTO t (a) VALUES (@b)",
        "INSERT INTO t (a) SELECT @b FROM u",
        "INSERT INTO t SELECT 1 FROM u ON CONFLICT DO UPDATE SET @a = 1",
        "INSERT INTO t SELECT 1 FROM u RETURNING @a",
        "INSERT INTO t WITH u AS (SELECT 1) SELECT (SELECT @a FROM u)",
        "MERGE INTO t USING (SELECT @a FROM u) v ON true WHEN MATCHED THEN DELETE",
        "WITH r AS (SELECT 1) SEARCH DEPTH FIRST BY a SET b SELECT @x FROM t",
    ] {
        assert_eq!(read(sql), nothing, "{sql}");
    }
    let many: String = (0..MAX_SOURCES).map(|at| format!(", t{at}")).collect();
    assert_eq!(read(&format!("SELECT @x FROM t{many}")), nothing);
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
            "WITH q(a, b) AS NOT MATERIALIZED (SELECT 1 FROM t) SELECT @x FROM q z, app.q y",
            &["z", "y=app.q"],
        ),
        (
            "WITH a AS (SELECT 1), b AS (SELECT @x FROM a) SELECT 1",
            &["a"],
        ),
        (
            "WITH RECURSIVE t AS (SELECT 1 FROM u WHERE a IN (SELECT @x FROM t)) SELECT 1",
            &["t"],
        ),
        // One of a subquery is known in that subquery alone.
        (
            "SELECT (WITH t AS (SELECT 1) SELECT 1 FROM t), @x FROM t",
            &["t=t"],
        ),
    ]);
}

/// As much as a statement at the guard's length cap has room for: compared
/// pair by pair it took a worker seconds in any build.
#[test]
fn the_longest_statement_is_read_soon() {
    let ctes = "a AS (SELECT 1 FROM t), ".repeat(2_000);
    for (sql, sources) in [
        (at_the_cap("SELECT @x FROM t", ""), 0),
        (at_the_cap("SELECT @x", " FROM t"), 1),
        (
            at_the_cap(
                &format!("WITH {ctes} b AS (SELECT 1) SELECT @x"),
                " FROM a, t",
            ),
            2,
        ),
    ] {
        let started = Instant::now();
        let read = refused_at_mark(&sql);
        let took = started.elapsed();
        assert!(took < SOON, "{took:?}");
        assert_eq!(read.sources.len(), sources);
    }
}

proptest! {
    /// Whatever the server refused is read to its end.
    #[test]
    fn any_statement_is_read(
        words in prop::collection::vec(prop::sample::select(vec![
            "select", "from", "join", "using", "with", "recursive", "as", "not", "materialized",
            "in", "update", "insert", "into", "values", "union", "order", "returning", "delete",
            "lateral", "on", "cross", "set", "explain", "t", "\"T\"", "U&\"t\"", ".", ",", "(", ")", "=", ":", "$1", "'x'",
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
