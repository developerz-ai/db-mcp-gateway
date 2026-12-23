//! What the caller reads: the construct, its place, why, and what to do
//! instead — and nothing of the statement's own data.

use super::*;

/// The line and column a message names; none for a clause or a statement.
type Place = Option<(u64, u64)>;

/// `(sql, where the refused part stands, what the message must name)`.
const REFUSED: &[(&str, Place, &[&str])] = &[
    (
        "SELECT a,\n  pg_sleep(1), pg_advisory_lock(7)",
        Some((2, 16)),
        &["function `pg_advisory_*`", "lock"],
    ),
    (
        "SELECT pg_terminate_backend(7)",
        Some((1, 8)),
        &["`pg_terminate_backend`", "cancel_query"],
    ),
    (
        "SELECT query_to_xml('x', true, true, '')",
        Some((1, 8)),
        &["query_to_xml*", "as the statement itself"],
    ),
    (
        "SELECT p.pg_cancel_backend FROM abs(1) p",
        Some((1, 10)),
        &["`pg_cancel_backend` after a dot", "without its table"],
    ),
    (
        "SELECT * FROM t\nJOIN pg_stat_activity a ON true",
        Some((2, 6)),
        &["`pg_stat_activity`", "db_activity", "get_query_history"],
    ),
    (
        "SELECT * FROM cron.job",
        Some((1, 15)),
        &["`cron.*`", "schedules"],
    ),
    (
        "SELECT * FROM t\nFOR UPDATE",
        None,
        &["`FOR UPDATE`", "drop the clause"],
    ),
    (
        "SELECT a INTO u FROM t",
        None,
        &["`SELECT ... INTO`", "drop the INTO"],
    ),
    (
        " EXPLAIN (COSTS off, ANALYZE) SELECT 1",
        None,
        &["`EXPLAIN ANALYZE`", "explain tool", "`analyze: true`"],
    ),
    (
        "EXPLAIN ANALYZE DELETE FROM t",
        None,
        &["statement `DELETE`", "query_write"],
    ),
    (
        "SELECT * FROM (VALUES (1)) schedule(day)",
        Some((1, 28)),
        &["`schedule` before a parenthesis", "write `AS` before it"],
    ),
    (
        "EXPLAIN SHOW server_version",
        None,
        &["`EXPLAIN` of a `SHOW`", "with run_query"],
    ),
    (
        "WITH x AS (DELETE FROM t RETURNING a) SELECT a FROM x",
        Some((1, 12)),
        &["`DELETE` inside a query", "the whole statement"],
    ),
    (
        "EXPLAIN UPDATE t SET a = 1",
        None,
        &["statement `UPDATE`", "query_write"],
    ),
    (
        "CREATE TABLE t (a int)",
        None,
        &["statement `CREATE`", "whatever the grant"],
    ),
    (
        "DO $$ BEGIN END $$",
        None,
        &["statement `DO`", "code block"],
    ),
    ("CHECKPOINT", None, &["statement `CHECKPOINT`"]),
    ("SET", None, &["statement `SET`"]),
    ("TABLE t", None, &["statement `TABLE`", "SELECT * FROM"]),
    (
        "DESCRIBE t",
        None,
        &["statement `DESCRIBE`", "describe_schema"],
    ),
    (
        "SHOW TABLES",
        None,
        &["statement `SHOW`", "describe_schema"],
    ),
    (
        "SET statement_timeout = 1",
        None,
        &["statement `SET`", "from the grant"],
    ),
    (
        "SET x = 1; SELECT 1",
        Some((1, 12)),
        &["second statement", "got 2", "a call of its own"],
    ),
    ("\\d t", Some((1, 1)), &["psql", "describe_schema"]),
    ("SELECT `a` FROM t", Some((1, 8)), &["double quotes"]),
    (
        "SELECT a FROM t GROUP BY ALL b, 'x'",
        Some((1, 30)),
        &["could not parse SQL", "at a name"],
    ),
    (
        "SELECT f(VARIADIC ARRAY[1])",
        Some((1, 19)),
        &["near `ARRAY`", "more plainly"],
    ),
    ("SELECT a, 'b", Some((1, 11)), &["not closed"]),
    (
        "SELECT U&\"a\" FROM t",
        Some((1, 8)),
        &["Unicode-escaped", "plainly"],
    ),
    ("SELECT 1 >-- c\n 2", Some((1, 10)), &["put a space"]),
    ("SELECT a, 1L", Some((1, 11)), &["different tokens"]),
];

#[test]
fn a_refusal_names_the_construct_its_place_and_the_way_out() {
    for (sql, place, names) in REFUSED {
        let message = refused(sql).to_string();
        match place {
            Some((line, column)) => {
                let at = format!(" at line {line}, column {column}");
                assert!(message.contains(&at), "`{sql}`: {message}");
            }
            None => assert!(!message.contains(" at line "), "`{sql}`: {message}"),
        }
        for name in *names {
            assert!(message.contains(name), "`{sql}`: no {name:?} in {message}");
        }
    }
}

/// "Drop ANALYZE" is said only to a caller whose statement then passes.
#[test]
fn advice_on_a_write_to_be_analyzed_depends_on_the_grant() {
    for sql in [
        "EXPLAIN ANALYZE DELETE FROM t",
        "EXPLAIN (ANALYZE, FORMAT JSON) DELETE FROM t",
    ] {
        for access in [Access::ReadOnly, Access::ReadWrite] {
            let refused = crate::exec::sql_guard::check_sql(sql, access);
            let advised = refused.expect_err(sql).to_string().contains("drop ANALYZE");
            let without = check_sql("EXPLAIN DELETE FROM t", access);
            assert_eq!(advised, without.is_ok(), "{access:?} `{sql}`: {without:?}");
        }
    }
}

/// The explain tool runs no write, so nobody is sent there with one.
#[test]
fn only_a_read_is_sent_to_the_explain_tool_to_be_analyzed() {
    for (sql, sent) in [
        ("EXPLAIN ANALYZE SELECT 1", true),
        ("EXPLAIN ANALYZE INSERT INTO t VALUES (1)", false),
        ("EXPLAIN (ANALYZE) UPDATE t SET a = 1", false),
    ] {
        let refused = crate::exec::sql_guard::check_sql(sql, Access::ReadWrite);
        let message = refused.expect_err(sql).to_string();
        assert_eq!(message.contains("analyze: true"), sent, "{message}");
    }
}

#[test]
fn a_statement_refused_whole_still_says_what_and_why() {
    for (sql, names) in [
        ("", "no statement"),
        ("SELECT a FROM t WHERE", "ends where more was expected"),
        (&format!("SELECT {}1", "- ".repeat(60)), "nests too deeply"),
    ] {
        let message = refused(sql).to_string();
        assert!(message.contains(names), "`{sql}`: {message}");
    }
}

/// Marked as every kind of token the caller chooses, at each place a refusal
/// can name.
#[test]
fn a_refusal_never_repeats_the_statement() {
    const MARK: &str = "s3cr3t";
    for (sql, ..) in REFUSED {
        for data in [
            format!("'{MARK}'"),
            format!("\"{MARK}\""),
            MARK.to_owned(),
            format!("$${MARK}$$"),
            format!("${MARK}$x${MARK}$"),
        ] {
            for text in [
                format!("{sql} {data}"),
                format!("{data} {sql}"),
                format!("SELECT {data}, {sql}"),
                sql.replacen(' ', &format!(" {data} "), 1),
                sql.replacen(' ', &format!(" {data}; "), 1),
            ] {
                for access in [Access::ReadOnly, Access::ReadWrite] {
                    if let Err(refused) = crate::exec::sql_guard::check_sql(&text, access) {
                        let message = refused.to_string();
                        assert!(!message.contains(MARK), "`{text}`: {message}");
                        assert!(message.len() < 500, "`{text}`: {message}");
                    }
                }
            }
        }
    }
}

/// A place is counted as sqlparser counts it: characters, not bytes.
#[test]
fn a_place_is_a_line_and_a_character() {
    let sql = "SELECT 'é',\r\n 'ключ', pg_notify('a', 'b')";
    let message = refused(sql).to_string();
    assert!(message.contains(" at line 2, column 10 "), "{message}");
    for (byte, _) in sql.char_indices() {
        let place = SqlLocation::of_byte(sql, byte).expect("in the text");
        assert_eq!(place.byte_in(sql), Some(byte));
    }
    assert_eq!(SqlLocation::of_byte(sql, sql.len() + 1), None);
    let past = SqlLocation { line: 9, column: 1 };
    assert_eq!(past.byte_in(sql), None);
}
