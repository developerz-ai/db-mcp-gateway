use super::*;

// --- Attribute notation: Postgres resolves `(x).f` and `row.f` to a call
// --- of `f` when no such column exists, with no parentheses in the text.

fn denied_as(sql: &str, want: &str) {
    match is_read_only(sql) {
        Err(Refusal::DeniedAttribute(got)) => assert_eq!(got, want, "for `{sql}`"),
        other => panic!("expected DeniedAttribute({want}) for `{sql}`, got {other:?}"),
    }
}

#[test]
fn denied_function_in_attribute_notation_rejected() {
    for (sql, want) in [
        (
            "SELECT (pid).pg_terminate_backend FROM pg_locks",
            "pg_terminate_backend",
        ),
        ("SELECT ('select 1'::text).ts_stat", "ts_stat"),
        ("SELECT (1).lo_creat", "lo_*"),
        ("SELECT (42).pg_advisory_lock", "pg_advisory_*"),
        ("SELECT (a).b.pg_cancel_backend FROM t", "pg_cancel_backend"),
        ("SELECT (a)[1].lo_unlink FROM t", "lo_*"),
        (
            r#"SELECT ("pid")."pg_terminate_backend" FROM t"#,
            "pg_terminate_backend",
        ),
        (
            "SELECT (pid).PG_TERMINATE_BACKEND FROM t",
            "pg_terminate_backend",
        ),
        (
            "SELECT 1 FROM t WHERE (pid).pg_cancel_backend",
            "pg_cancel_backend",
        ),
        ("SELECT ('http://x'::text).http_get", "http_get"),
        ("SELECT ((1).lo_creat)", "lo_*"),
        ("SELECT (t.v).pg_notify FROM t", "pg_notify"),
    ] {
        denied_as(sql, want);
    }
}

/// `row.f` passes the whole row: a subquery shaped like the argument's
/// composite type is enough to call a one-argument function.
#[test]
fn denied_function_as_qualified_column_rejected() {
    for (sql, want) in [
        (
            "SELECT r.http FROM (SELECT 'GET', 'http://x', NULL, NULL, NULL) r",
            "http",
        ),
        ("SELECT t.HTTP FROM t", "http"),
        (
            "SELECT 1 FROM t ORDER BY t.pg_advisory_lock",
            "pg_advisory_*",
        ),
        ("SELECT t.pgr_dijkstra FROM t", "pgr_*"),
    ] {
        denied_as(sql, want);
    }
}

/// The "row" of a function in FROM is the bare value it returns, so its alias
/// passes a number or a text to any one-argument function.
#[test]
fn denied_function_of_a_from_functions_alias_rejected() {
    for (sql, want) in [
        (
            "SELECT pid.pg_terminate_backend FROM generate_series(1, 9) AS pid",
            "pg_terminate_backend",
        ),
        (
            "SELECT count(*) FROM unnest(ARRAY[1]) p WHERE p.pg_cancel_backend",
            "pg_cancel_backend",
        ),
        (
            "SELECT p.\"pg_cancel_backend\" FROM abs(1) p(x)",
            "pg_cancel_backend",
        ),
        (
            "SELECT f.pg_read_file FROM unnest(ARRAY['PG_VERSION']) f",
            "pg_read_file",
        ),
        (
            "SELECT q.ts_stat FROM unnest(ARRAY['SELECT pg_notify(1, 2)']) q",
            "ts_stat",
        ),
        (
            "SELECT s.setseed FROM unnest(ARRAY[0.5::float8]) s",
            "setseed",
        ),
        (
            "SELECT u.http_get FROM unnest(ARRAY['http://x']) u",
            "http_get",
        ),
        (
            "SELECT j.unschedule FROM generate_series(1, 9) j",
            "unschedule",
        ),
        (
            "SELECT j.alter_job FROM generate_series(1, 9) j",
            "alter_job",
        ),
        (
            "SELECT q.run_command_on_workers FROM unnest(ARRAY['x']) q",
            "run_command_on_*",
        ),
    ] {
        denied_as(sql, want);
    }
}

/// The parser tries a keyword as many things before it takes it as a name.
/// Whatever it settles on, the name after the dot is seen.
#[test]
fn a_keyword_before_the_dot_hides_nothing() {
    for word in sqlparser::keywords::ALL_KEYWORDS {
        for sql in [
            format!("SELECT {word}.pg_cancel_backend FROM abs(1) AS {word}"),
            format!("SELECT 1, {word}.pg_cancel_backend::text a FROM abs(1) {word}"),
            format!("SELECT NOT {word}.pg_cancel_backend FROM abs(1) {word}"),
            format!("SELECT f({word}.lo_unlink) FROM abs(1) {word}"),
            format!("SELECT 1 FROM abs(1) {word} WHERE {word}.pg_cancel_backend"),
            format!("SELECT 1 FROM abs(1) {word} ORDER BY {word}.lo_unlink, 1"),
            format!("SELECT CASE {word}.lo_unlink WHEN 1 THEN 2 END FROM abs(1) {word}"),
            format!("INSERT INTO t SELECT {word}.lo_unlink FROM abs(1) {word}"),
        ] {
            assert!(check_sql(&sql, Access::ReadWrite).is_err(), "`{sql}`");
        }
    }
}

/// Three or more parts: `t.col.f` is `f(t.col)` — a call with the
/// column's value, which any one-argument function accepts.
#[test]
fn denied_function_after_a_column_rejected() {
    for (sql, want) in [
        ("SELECT s.t.set_config FROM s.t", "set_config"),
        ("SELECT t.x.pg_ls_dir FROM t", "pg_ls_dir"),
        ("SELECT t.url.http_get FROM t", "http_get"),
    ] {
        denied_as(sql, want);
    }
}

/// `x.name` passes one argument. An ordinary word whose function takes more
/// can only be a column there, however it is qualified.
#[test]
fn qualified_column_named_like_a_multi_argument_function_allowed() {
    ok("SELECT r.invoke, t.schedule, t.treat FROM r JOIN t ON true");
    ok("SELECT app.tasks.schedule, (t).invoke FROM app.tasks JOIN t ON true");
    ok("SELECT 1 FROM t WHERE t.schedule > 0 ORDER BY t.schedule");
    let call = is_read_only("SELECT schedule('* * * * *', 'DELETE FROM t')");
    assert_eq!(call, Err(Refusal::DeniedFunction("schedule")));
}

#[test]
fn attribute_notation_checked_in_write_mode() {
    for sql in [
        "UPDATE t SET a = (1).lo_creat",
        "INSERT INTO t SELECT (pid).pg_terminate_backend FROM s",
        "DELETE FROM t WHERE (pid).pg_terminate_backend RETURNING t.id",
    ] {
        assert!(
            matches!(
                check_sql(sql, Access::ReadWrite),
                Err(Refusal::DeniedAttribute(_))
            ),
            "for `{sql}`"
        );
    }
}

#[test]
fn ordinary_field_access_still_allowed() {
    ok("SELECT t.id, t.http_status, s.t.name FROM s.t");
    ok("SELECT (t).id, (t.addr).city, (a).b.c FROM t");
    ok("SELECT a[1], a[1].b, m['k'] FROM t");
    ok("SELECT lo_price, http, invoke FROM t");
    ok("SELECT (pid).pg_backend_pid FROM t");
}

/// The price of matching a family by prefix: a qualified column whose name
/// starts like one is refused. Unqualified, it is only ever a column.
#[test]
fn qualified_column_named_like_a_denied_family_is_refused() {
    denied_as("SELECT l.lo_revenue FROM lineorder l", "lo_*");
    let message = refused("SELECT l.lo_revenue FROM lineorder l").to_string();
    assert!(message.contains("write it without its table"), "{message}");
    ok("SELECT lo_revenue FROM lineorder");
}
