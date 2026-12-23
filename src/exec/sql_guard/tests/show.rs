//! `SHOW` reads one setting. The parser keeps the words after `SHOW` and
//! drops the rest, so what follows is checked in the text.

use super::*;

#[test]
fn show_of_one_setting_is_a_read() {
    for sql in [
        "SHOW server_version",
        "show search_path;",
        "SHOW ALL",
        "SHOW \"TimeZone\"",
        "SHOW pg_trgm.similarity_threshold -- c",
        "SHOW a.b.c",
        "SHOW TIME ZONE",
        "SHOW transaction isolation level",
        "SHOW SESSION AUTHORIZATION ;",
        "/* c */ ; SHOW /* c */ statement_timeout ; ;",
    ] {
        for access in [Access::ReadOnly, Access::ReadWrite] {
            let guarded = GuardedSql::parse(sql, access).unwrap_or_else(|e| panic!("`{sql}`: {e}"));
            assert_eq!(guarded.required_access(), Access::ReadOnly, "`{sql}`");
        }
    }
}

#[test]
fn show_of_anything_else_is_refused() {
    for sql in [
        "SHOW",
        "SHOW;",
        "SHOW TABLES",
        "SHOW DATABASES",
        "SHOW COLUMNS FROM t",
        "SHOW CREATE TABLE t",
        "SHOW INDEXES FROM t",
        "SHOW x y",
        "SHOW x LIKE 'y'",
        "SHOW x.",
        "SHOW .x",
        "SHOW x..y",
        "SHOW 'x'",
        "SHOW $1",
        "SHOW (x)",
        "SHOW x, y",
        "SHOW lo_creat(1)",
        "SHOW TIME ZONE x",
        "SHOW \"TIME\" ZONE",
    ] {
        for access in [Access::ReadOnly, Access::ReadWrite] {
            let got = check_sql(sql, access);
            assert!(
                matches!(got, Err(Refusal::NotAllowed("SHOW") | Refusal::Parse(_))),
                "`{sql}`: {got:?}"
            );
        }
    }
}

/// A setting has no plan, so Postgres takes no `EXPLAIN SHOW`: not the
/// caller's, and not the one the explain tool puts in front.
#[tokio::test]
async fn show_is_not_explained() {
    for access in [Access::ReadOnly, Access::ReadWrite] {
        for sql in [
            "EXPLAIN SHOW server_version",
            "EXPLAIN (ANALYZE) SHOW server_version",
            "EXPLAIN SHOW x y",
        ] {
            assert_eq!(check_sql(sql, access), Err(Refusal::ExplainShow), "{sql}");
        }
        for sql in ["SHOW server_version", "EXPLAIN SHOW server_version"] {
            let explained = GuardedSql::parse_explained_for("alice", sql, access).await;
            assert_eq!(explained, Err(GuardError::ExplainShow), "{sql}");
        }
        for sql in ["SELECT 1", "EXPLAIN SELECT 1"] {
            let explained = GuardedSql::parse_explained_for("alice", sql, access).await;
            assert!(explained.is_ok(), "{sql}: {explained:?}");
        }
    }
}
