use serde_json::json;

use super::*;

/// How the one param of `sql` is bound.
fn bound(sql: &str, param: Value) -> String {
    let params = [QueryParam::Json(param)];
    match params_of(sql, &params)[0] {
        Asked::Nulls {
            count,
            only_compared,
        } => format!("Nulls({count}, {only_compared})"),
        known => format!("{:?}", known.bound(None)),
    }
}

#[test]
fn an_array_is_one_where_the_statement_asks_for_one() {
    for sql in [
        "SELECT 1 FROM t WHERE id = ANY ($1::uuid[])",
        "SELECT 1 FROM t WHERE id = any(CAST($1 AS uuid[]))",
        "SELECT 1 FROM t WHERE id = any($1)",
        "SELECT 1 FROM t WHERE id <> ALL( $1 /* ids */ )",
        r#"SELECT $1::app."Order Status" []"#,
        "SELECT $1::character varying(20)[]",
        "SELECT $1::timestamp with time zone[]",
        "SELECT $1::text IS NULL OR tag = any($1::text[])",
        "SELECT $1::numeric(5, -2)[]",
    ] {
        assert_eq!(bound(sql, json!(["a"])), r#"Texts([Some("a")])"#, "{sql}");
    }
    for sql in [
        "SELECT jsonb_array_length($1)",
        "SELECT $1::jsonb -> 0, tags[1] FROM t",
        "SELECT $1::jsonb AND tags[1] = 'a' FROM t",
        "SELECT 1 FROM t WHERE doc @> $1",
        "SELECT any_of($1), '$1::text[]' -- = any($1)",
        "SELECT $1",
        "SELECT $1::a($1::b)[] FROM t",
        "SELECT $1::numeric(5",
    ] {
        assert!(bound(sql, json!(["a"])).starts_with("Plain("), "{sql}");
    }
    // Each by its own number, and only an array can be one.
    let params = [json!([1]), json!([1]), json!({"a": 1})].map(QueryParam::Json);
    let sql = "SELECT $2::int[], $1, $3::int[]";
    let bound: Vec<Param<'_>> = params_of(sql, &params)
        .into_iter()
        .map(|asked| asked.bound(None))
        .collect();
    assert_eq!(bound[0], Param::Plain(&params[0]));
    assert_eq!(bound[1], Param::Integers(vec![Some(1)]));
    assert_eq!(bound[2], Param::Plain(&params[2]));
}

/// Of a type that is never closed, a scan to the end of the statement for
/// each placeholder would be one of 64 KiB, ten thousand times.
#[test]
fn a_statement_full_of_placeholders_is_read_in_one_pass() {
    let sql = "$1::a(".repeat(64 * 1024 / 6);
    let started = std::time::Instant::now();
    assert!(bound(&sql, json!(["a"])).starts_with("Plain("));
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn integers_stay_integers_and_the_rest_is_text() {
    for (param, want) in [
        (json!([1, null, -2]), "Integers([Some(1), None, Some(-2)])"),
        (json!([1, 2.5]), r#"Texts([Some("1"), Some("2.5")])"#),
        (json!([true, null]), r#"Texts([Some("true"), None])"#),
        (json!([{"a": 1}]), r#"Texts([Some("{\"a\":1}")])"#),
        (json!([null]), "Texts([None])"),
        (json!([]), "Texts([])"),
    ] {
        assert_eq!(bound("SELECT $1::numeric[]", param), want);
    }
}

/// An empty list, or one of NULLs, is of the type of what it is compared with,
/// and that is asked for, whatever else the statement does with it. Where every
/// use of it casts it, there is nothing to ask.
#[test]
fn an_array_of_nothing_is_asked_about_where_it_is_compared() {
    for (sql, nothing, null) in [
        (
            "SELECT 1 FROM t WHERE id = any($1) AND other <> ALL ($1)",
            "Nulls(0, true)",
            "Nulls(1, true)",
        ),
        (
            "SELECT 1 FROM t WHERE $1::int[] IS NULL OR id = ANY ($1)",
            "Nulls(0, false)",
            "Nulls(1, false)",
        ),
        (
            "SELECT 1 FROM t WHERE id = any($1) OR cardinality($1) = 0",
            "Nulls(0, false)",
            "Nulls(1, false)",
        ),
        (
            "SELECT 1 FROM t WHERE $1::uuid[] IS NULL OR id = any($1::uuid[])",
            "Texts([])",
            "Texts([None])",
        ),
        (
            "SELECT jsonb_array_length($1)",
            "Plain(Json(Array []))",
            "Plain(Json(Array [Null]))",
        ),
    ] {
        assert_eq!(bound(sql, json!([])), nothing, "{sql}");
        assert_eq!(bound(sql, json!([null])), null, "{sql}");
    }
    let some = bound("SELECT 1 FROM t WHERE id = any($1)", json!([1, null]));
    assert_eq!(some, "Integers([Some(1), None])");
}
