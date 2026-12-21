use super::*;

// --- Write mode (Access::ReadWrite) -------------------------------------

fn ok_write(sql: &str) {
    let got = check_sql(sql, Access::ReadWrite);
    assert!(
        got.is_ok(),
        "expected `{sql}` allowed for writes, got {got:?}"
    );
}

fn rejected_write_not_allowed(sql: &str, kind: &str) {
    match check_sql(sql, Access::ReadWrite) {
        Err(GuardError::NotAllowed(got)) => assert_eq!(got, kind, "for `{sql}`"),
        other => panic!("expected NotAllowed({kind}) for `{sql}`, got {other:?}"),
    }
}

fn rejected_write(sql: &str, want: GuardError) {
    let got = check_sql(sql, Access::ReadWrite);
    assert_eq!(
        got,
        Err(want.clone()),
        "expected `{sql}` rejected as {want:?}, got {got:?}"
    );
}

fn rejected_write_denied(sql: &str, fn_name: &str) {
    match check_sql(sql, Access::ReadWrite) {
        Err(GuardError::DeniedFunction(got)) => assert_eq!(got, fn_name, "for `{sql}`"),
        other => panic!("expected DeniedFunction({fn_name}) for `{sql}`, got {other:?}"),
    }
}

#[test]
fn write_mode_allows_data_writes() {
    ok_write("INSERT INTO users (id, email) VALUES (1, 'a@b.c')");
    ok_write("INSERT INTO archive SELECT * FROM users WHERE active = false");
    ok_write("UPDATE users SET email = 'x@y.z' WHERE id = 1");
    ok_write("DELETE FROM users WHERE id = 1");
    ok_write("INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET id = 2");
    ok_write("INSERT INTO t (id) VALUES (1) ON CONFLICT DO NOTHING");
    ok_write("DELETE FROM users WHERE id = 1 RETURNING id, email");
}

#[test]
fn write_mode_still_allows_reads() {
    // Read is a subset of read-write — a `query_write` caller can still SELECT.
    ok_write("SELECT id, email FROM users WHERE id = 1");
    ok_write("WITH x AS (SELECT 1) SELECT * FROM x");
    ok_write("EXPLAIN SELECT 1");
}

/// `EXPLAIN` without `ANALYZE` does not execute; once the wrapper is
/// peeled, the shape check sees a write statement and the ReadWrite grant
/// covers it. ANALYZE still executes and stays rejected — the write grant
/// must not become a way to bypass the row cap.
#[test]
fn write_mode_allows_explain_of_a_write() {
    ok_write("EXPLAIN INSERT INTO t VALUES (1)");
    ok_write("EXPLAIN (FORMAT JSON) UPDATE users SET x = 1");
    ok_write("EXPLAIN DELETE FROM users WHERE id = 1");
    rejected_write(
        "EXPLAIN ANALYZE INSERT INTO t VALUES (1)",
        GuardError::ExplainAnalyze,
    );
    rejected_write(
        "EXPLAIN (ANALYZE) DELETE FROM users",
        GuardError::ExplainAnalyze,
    );
}

/// Postgres accepts the British spelling `ANALYSE` everywhere it accepts
/// `ANALYZE`, and it executes just the same. Under a write grant an
/// unrecognised spelling would run and commit the write while the guard
/// classified the call as a plain EXPLAIN.
#[test]
fn write_mode_rejects_explain_analyse_spelling() {
    for sql in [
        "EXPLAIN (ANALYSE) DELETE FROM users",
        "EXPLAIN (analyse) DELETE FROM users",
        "EXPLAIN (ANALYSE true) DELETE FROM users",
        "EXPLAIN (ANALYSE on, FORMAT JSON) UPDATE users SET x = 1",
        "EXPLAIN (ANALYZE on) INSERT INTO t VALUES (1)",
    ] {
        rejected_write(sql, GuardError::ExplainAnalyze);
    }
    // sqlparser 0.63 does not know the bare `ANALYSE` keyword and fails the
    // parse; a bump that learns it sets `analyze`. Either way, never Ok.
    for sql in [
        "EXPLAIN ANALYSE DELETE FROM users",
        "EXPLAIN ANALYSE VERBOSE DELETE FROM users",
    ] {
        let got = check_sql(sql, Access::ReadWrite);
        assert!(
            matches!(got, Err(GuardError::Parse(_) | GuardError::ExplainAnalyze)),
            "expected `{sql}` rejected, got {got:?}"
        );
    }
}

#[test]
fn write_mode_still_blocks_schema_mods() {
    // "write data, no schema mods" — DDL and privilege ops stay blocked
    // even with a write grant.
    rejected_write_not_allowed("TRUNCATE users", "TRUNCATE");
    rejected_write_not_allowed("DROP TABLE users", "DROP");
    rejected_write_not_allowed("CREATE TABLE t (id int)", "CREATE TABLE");
    rejected_write_not_allowed("ALTER TABLE users ADD COLUMN x int", "ALTER TABLE");
    rejected_write_not_allowed("GRANT SELECT ON users TO bob", "GRANT");
    rejected_write_not_allowed("REVOKE SELECT ON users FROM bob", "REVOKE");
    rejected_write_not_allowed("COPY users FROM '/tmp/foo'", "COPY");
    rejected_write_not_allowed("BEGIN", "BEGIN/START");
}

#[test]
fn write_mode_still_rejects_multi_statement() {
    // A write can't ride in behind another statement.
    assert!(matches!(
        check_sql("DELETE FROM users; DROP TABLE users", Access::ReadWrite),
        Err(GuardError::MultiStatement(2))
    ));
    assert!(matches!(
        check_sql(
            "INSERT INTO t VALUES (1); INSERT INTO t VALUES (2)",
            Access::ReadWrite
        ),
        Err(GuardError::MultiStatement(2))
    ));
}

#[test]
fn write_mode_still_blocks_denied_functions() {
    // Filesystem/network functions stay denied in every read position of a
    // write statement.
    rejected_write_denied(
        "INSERT INTO t (data) VALUES (pg_read_file('/etc/passwd'))",
        "pg_read_file",
    );
    rejected_write_denied(
        "INSERT INTO t SELECT pg_read_file('/etc/passwd')",
        "pg_read_file",
    );
    rejected_write_denied(
        "UPDATE t SET data = pg_read_file('/etc/passwd') WHERE id = 1",
        "pg_read_file",
    );
    rejected_write_denied(
        "DELETE FROM t WHERE data = pg_read_file('/etc/passwd')",
        "pg_read_file",
    );
    rejected_write_denied(
        "DELETE FROM t WHERE id = 1 RETURNING pg_read_file('/etc/passwd')",
        "pg_read_file",
    );
    rejected_write_denied(
        "INSERT INTO t (id) VALUES (1) ON CONFLICT (id) DO UPDATE SET data = pg_read_file('/x')",
        "pg_read_file",
    );
}

/// `pg_settings` carries an `UPDATE` rule that calls `set_config` — a
/// session change that outlives the statement on a pooled connection.
#[test]
fn write_mode_rejects_updating_pg_settings() {
    for sql in [
        "UPDATE pg_settings SET setting = 'x' WHERE name = 'role'",
        "UPDATE pg_catalog.pg_settings s SET setting = 'off' WHERE s.name = 'jit'",
        "UPDATE ONLY PG_SETTINGS SET setting = 'x'",
        "UPDATE ONLY (pg_catalog.pg_settings) SET setting = 'x'",
        r#"UPDATE "pg_settings" SET setting = 'x'"#,
        // As a Turkish single-byte locale folds it.
        "UPDATE pg_settİngs SET setting = 'x'",
        "UPDATE ONLY (pg_catalog.PG_SETTİNGS) SET setting = 'x'",
        "EXPLAIN UPDATE pg_settings SET setting = 'x'",
    ] {
        rejected_write_denied(sql, "set_config");
    }
    ok_write("UPDATE t SET v = s.setting FROM pg_settings s WHERE s.name = t.name");
    ok_write("UPDATE my_pg_settings SET setting = 'x'");
    ok_write("UPDATE ONLY t SET v = 1");
    ok_write("UPDATE orders AS pg_settings SET status = 'closed'");
    ok_write("UPDATE orders pg_settings SET status = 'closed'");
    ok_write("UPDATE pg_settings.orders SET status = 'closed'");
    ok_write(r#"UPDATE "ONLY" pg_settings SET v = 1"#);
    rejected_write_denied(
        "UPDATE pg_settings AS orders SET setting = 'x'",
        "set_config",
    );
}

#[test]
fn write_mode_rejects_write_hidden_in_select_body() {
    // Write mode widens to a *top-level* INSERT/UPDATE/DELETE only. A write
    // buried in a SELECT's CTE stays rejected — the top-level statement is a
    // Query, which is always walked read-only. Use a plain write instead.
    rejected_write(
        "WITH x AS (INSERT INTO t VALUES (1) RETURNING id) SELECT * FROM x",
        GuardError::WriteInReadPath("INSERT"),
    );
    rejected_write(
        "WITH x AS (UPDATE t SET a = 1 RETURNING id) SELECT * FROM x",
        GuardError::WriteInReadPath("UPDATE"),
    );
}

#[test]
fn read_mode_rejects_writes_write_mode_gates_them() {
    // The same INSERT: rejected under ReadOnly, allowed under ReadWrite.
    assert!(matches!(
        check_sql("INSERT INTO t VALUES (1)", Access::ReadOnly),
        Err(GuardError::NotAllowed("INSERT"))
    ));
    assert!(check_sql("INSERT INTO t VALUES (1)", Access::ReadWrite).is_ok());
}

/// The refusal wording must hold in the write tier too, where INSERT /
/// UPDATE / DELETE are admitted.
#[test]
fn not_allowed_message_is_accurate_in_both_tiers() {
    let read = is_read_only("DROP TABLE t").expect_err("DDL refused");
    let write = check_sql("DROP TABLE t", Access::ReadWrite).expect_err("DDL refused");
    for msg in [read.to_string(), write.to_string()] {
        assert!(!msg.contains("only SELECT and EXPLAIN"), "{msg}");
        assert!(msg.contains("INSERT/UPDATE/DELETE"), "{msg}");
    }
}
