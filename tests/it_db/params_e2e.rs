//! `params` on `run_query` and `explain`, end to end against the real target:
//! each JSON type binds as its SQL type, a param is only ever a value, the
//! guard still reads the SQL alone, and the audit row stores the params.
//! Every call asserts its audit row.

use std::time::Duration;

use serde_json::{Value, json};

use crate::common::audit::calls_for_request;
use crate::common::gateway::{LoggedInGateway, spawn_logged_in};
use crate::common::idp::MockUser;

/// A Postgres target the caller may read, and a Redis one it may too: the
/// Redis server is never reached, `params` is refused before any connection.
const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: app
        password: app-dev-only
  - name: cache
    kind: redis
    host: localhost
    port: 6379
    tls: insecure
    databases:
      - name: "0"
        role: nobody
        password: never-used

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_read }
      - { server: cache, database: "0", action: query_read }
"#;

/// The same target for one who may write to it.
const WRITE_YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_write }
"#;

async fn boot() -> LoggedInGateway {
    boot_with(YAML).await
}

async fn boot_with(yaml: &str) -> LoggedInGateway {
    let user = MockUser {
        sub: format!("params-{}", uuid::Uuid::new_v4().simple()),
        email: "params-e2e@example.com".to_string(),
        groups: vec!["engineers".to_string()],
    };
    spawn_logged_in(&crate::common::pg_target::config_yaml(yaml), user).await
}

/// One tool call's JSON-RPC response and the gateway `request_id` the
/// `x-request-id` header names, the key of that call's own audit row.
struct Called {
    request_id: String,
    response: Value,
}

async fn call_tool(gw: &LoggedInGateway, tool: &str, arguments: Value) -> Called {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .build()
        .expect("client")
        .post(format!("{}/mcp", gw.url))
        .bearer_auth(&gw.bearer)
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": tool, "arguments": arguments }
        }))
        .send()
        .await
        .expect("gateway answers");
    let request_id = http.headers()["x-request-id"]
        .to_str()
        .expect("x-request-id is text")
        .to_owned();
    let response = http.json().await.expect("JSON-RPC body");
    Called {
        request_id,
        response,
    }
}

async fn run_query(gw: &LoggedInGateway, sql: &str, params: Value) -> Called {
    let arguments = json!({ "server": "target", "database": "app", "sql": sql, "params": params });
    call_tool(gw, "run_query", arguments).await
}

/// The one audit row of `called`: `(outcome, params, db_type)`. Keyed by its
/// own `request_id`, so an earlier call's row can never stand in for it.
async fn audit_of(
    gw: &LoggedInGateway,
    called: &Called,
) -> (String, Option<Value>, Option<String>) {
    let rows: Vec<(String, Option<Value>, Option<String>)> =
        sqlx::query_as("SELECT outcome, params, db_type FROM audit_calls WHERE request_id = $1")
            .bind(&called.request_id)
            .fetch_all(&gw.state_db)
            .await
            .expect("audit_calls lookup query runs");
    assert_eq!(rows.len(), 1, "one audit row per call: {rows:?}");
    assert_eq!(
        calls_for_request(&gw.state_db, &called.request_id)
            .await
            .len(),
        1
    );
    rows.into_iter().next().expect("one row")
}

fn payload(called: &Called) -> Value {
    let response = &called.response;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("tool result text: {response}"));
    serde_json::from_str(text).expect("payload is JSON")
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn each_json_type_binds_and_the_audit_row_stores_the_params() {
    let gw = boot().await;
    let params = json!([7, "hi", true, 1.5, {"k": "v"}, null, [1, 2]]);
    let resp = run_query(
        &gw,
        "SELECT $1 + 1 AS i, $2 AS t, NOT $3 AS b, $4 * 2 AS f, $5 ->> 'k' AS j, \
         $6::int IS NULL AS n, jsonb_array_length($7) AS len",
        params.clone(),
    )
    .await;
    assert_eq!(
        resp.response["result"]["isError"], false,
        "{}",
        resp.response
    );
    let body = payload(&resp);
    assert_eq!(body["rows"][0], json!([8, "hi", false, 3.0, "v", true, 2]));
    let (outcome, stored, _) = audit_of(&gw, &resp).await;
    assert_eq!(outcome, "success");
    assert_eq!(stored, Some(params));

    // An int8 param compares with an int4 column; a call without params
    // stores none.
    let resp = run_query(
        &gw,
        "SELECT count(*) AS n FROM generate_series(1, 10) AS g WHERE g > $1",
        json!([7]),
    )
    .await;
    assert_eq!(payload(&resp)["rows"][0][0], 3, "{}", resp.response);
    assert_eq!(audit_of(&gw, &resp).await.0, "success");
    let resp = run_query(&gw, "SELECT 1", json!([])).await;
    assert_eq!(
        resp.response["result"]["isError"], false,
        "{}",
        resp.response
    );
    let (outcome, stored, _) = audit_of(&gw, &resp).await;
    assert_eq!(outcome, "success");
    assert_eq!(stored, None);
}

/// A JSON array is an SQL one where the statement can take nothing else, and
/// `jsonb` everywhere else: `= ANY ($1::uuid[])` with a list of ids is how an
/// agent asks for several rows. A string in Postgres' own form works as well.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_json_array_binds_as_an_sql_array_where_one_is_asked_for() {
    let gw = boot().await;
    let (one, other) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let ids = format!("FROM (VALUES ('{one}'::uuid), ('{other}')) AS t(id)");
    for (sql, params, want) in [
        (
            format!("SELECT id::text {ids} WHERE id = ANY ($1::uuid[])"),
            json!([[one, uuid::Uuid::new_v4()]]),
            json!([[one]]),
        ),
        (
            format!("SELECT id::text {ids} WHERE id <> all(CAST($1 AS uuid[]))"),
            json!([[one]]),
            json!([[other]]),
        ),
        (
            format!("SELECT count(*) {ids} WHERE id = any($1::uuid[])"),
            json!([format!("{{{one},{other}}}")]),
            json!([[2]]),
        ),
        (
            "SELECT t FROM unnest(ARRAY['a','b','c,\"d']) t WHERE t = any($1)".to_owned(),
            json!([["a", "c,\"d"]]),
            json!([["a"], ["c,\"d"]]),
        ),
        (
            "SELECT g FROM generate_series(1, 9) g WHERE g = any($1) AND g = any($2::int[]) \
             AND g::text = any($1::text[])"
                .to_owned(),
            json!([[2, 3, 12], [3, null, 4]]),
            json!([[3]]),
        ),
        (
            "SELECT $1::text[] IS NULL, cardinality($2::text[]), $3::numeric[]::text, \
             $4::jsonb[]::text, $5::bool[]::text"
                .to_owned(),
            json!([null, [], [1, 2.5], [{"a": 1}], [true, false]]),
            json!([[true, 0, "{1,2.5}", "{\"{\\\"a\\\": 1}\"}", "{t,f}"]]),
        ),
        // Both in one statement, each as it stands there.
        (
            "SELECT jsonb_array_length($1), $2::jsonb -> 0, cardinality($3::int[])".to_owned(),
            json!([["a", "b"], [7], [1, 2, 3]]),
            json!([[2, 7, 3]]),
        ),
    ] {
        let resp = run_query(&gw, &sql, params.clone()).await;
        let answered = resp.response["result"]["isError"] == false;
        assert!(answered, "{sql}: {}", resp.response);
        assert_eq!(payload(&resp)["rows"], want, "{sql}");
        let (outcome, stored, _) = audit_of(&gw, &resp).await;
        assert_eq!(outcome, "success");
        assert_eq!(stored, Some(params), "the row keeps what was sent");
    }

    let explained = call_tool(
        &gw,
        "explain",
        json!({ "server": "target", "database": "app", "params": [[1, 2]],
                "sql": "SELECT relname FROM pg_class WHERE oid = any($1::oid[])" }),
    )
    .await;
    let answered = explained.response["result"]["isError"] == false;
    assert!(answered, "{}", explained.response);
    assert_eq!(audit_of(&gw, &explained).await.0, "success");
}

/// An empty list of ids is what an agent has when nothing was found: it is one
/// of whatever it is compared with, as is a list of NULLs, and no row is of it.
/// Nor is any left out of `<> ALL`, which a NULL in its place would do.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_list_is_one_of_what_it_is_compared_with() {
    let gw = boot().await;
    let uuid = "0b9c0000-0000-0000-0000-000000000001";
    let at = "2026-01-02 03:04:05+00";
    let mut calls = Vec::new();
    for (column, value, bare) in [
        ("int", json!(1), true),
        ("bigint", json!(1), true),
        ("text", json!("1"), true),
        // The elements are strings, and those are text until cast.
        ("uuid", json!(uuid), false),
        ("timestamptz", json!(at), false),
    ] {
        let written = value.as_str().map_or("1".to_owned(), str::to_owned);
        let rows = format!("FROM (VALUES ('{written}'::{column}), (NULL)) AS t(v)");
        let count = |condition: &str| format!("SELECT count(*) {rows} WHERE {condition}");
        for by in ["$1".to_owned(), format!("$1::{column}[]")] {
            // In SQL a NULL is in no list but the empty one: `NULL <> ALL` of
            // that holds.
            for (condition, empty, of_null) in [
                (format!("v = ANY ({by})"), 0, 0),
                (format!("NOT v = ANY ({by})"), 2, 0),
                (format!("v <> ALL ({by})"), 2, 0),
                (format!("v < ANY ({by}) OR v IS NULL"), 1, 1),
            ] {
                calls.push((count(&condition), json!([[]]), empty));
                calls.push((count(&condition), json!([[null]]), of_null));
                calls.push((count(&condition), json!([[null, null]]), of_null));
            }
        }
        let by = if bare {
            "$1".to_owned()
        } else {
            format!("$1::{column}[]")
        };
        calls.push((count(&format!("v = ANY ({by})")), json!([[value, null]]), 1));
    }
    // Beside others, twice, and where more than one type is compared.
    calls.push((
        "SELECT count(*) FROM generate_series(1, 9) g \
         WHERE g > $1 AND g <> ALL ($2) AND (g = $3 OR NOT g::bigint = ANY ($2))"
            .to_owned(),
        json!([3, [], 4]),
        6,
    ));
    for (sql, params, want) in calls {
        let resp = run_query(&gw, &sql, params.clone()).await;
        let answered = resp.response["result"]["isError"] == false;
        assert!(answered, "{sql} {params}: {}", resp.response);
        assert_eq!(payload(&resp)["rows"], json!([[want]]), "{sql} {params}");
        let (outcome, stored, _) = audit_of(&gw, &resp).await;
        assert_eq!((outcome.as_str(), stored), ("success", Some(params)));
    }

    let arguments =
        |sql: &str| json!({ "server": "target", "database": "app", "params": [[]], "sql": sql });
    let sql = "SELECT relname FROM pg_class WHERE oid = any($1)";
    let explained = call_tool(&gw, "explain", arguments(sql)).await;
    let answered = explained.response["result"]["isError"] == false;
    assert!(answered, "{}", explained.response);
    assert_eq!(audit_of(&gw, &explained).await.0, "success");

    // What is wrong with the statement is still said of it, and where.
    let resp = run_query(
        &gw,
        "SELECT 1 FROM pg_class WHERE oidd = any($1)",
        json!([[]]),
    )
    .await;
    let body = payload(&resp);
    assert_eq!(body["position"], 30, "{body}");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.ends_with("42703 column does not exist: oidd"),
        "{body}"
    );
    assert_eq!(audit_of(&gw, &resp).await.0, "undefined_object");
}

/// `$1::int[] IS NULL OR id = ANY ($1)` is how an optional filter is written,
/// and with an empty list it lets no row through. The cast beside the
/// comparison says its type, or another one: then the array is text, which can
/// be cast to that.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_list_can_be_cast_beside_the_comparison() {
    let gw = boot().await;
    let filter = "SELECT count(*) FROM (VALUES (1::bigint), (2)) t(id) WHERE";
    let mut wrong = Vec::new();
    for (sql, of_empty, of_null) in [
        (
            "SELECT $1::int[], 1 = ANY($1)".to_owned(),
            json!([[], false]),
            json!([[null], null]),
        ),
        (
            "SELECT $1::uuid[], NULL::uuid = ANY($1)".to_owned(),
            json!([[], false]),
            json!([[null], null]),
        ),
        (
            format!("{filter} $1::int[] IS NULL OR id = ANY($1)"),
            json!([0]),
            json!([0]),
        ),
        (
            format!("{filter} id = ANY($1) OR CAST($1 AS int[]) IS NULL"),
            json!([0]),
            json!([0]),
        ),
        (
            format!("{filter} id <> ALL($1) OR cardinality($1) = 0"),
            json!([2]),
            json!([0]),
        ),
        // Two types of one array, whichever of them Postgres reads first.
        (
            "SELECT $1::uuid[], 'x'::text = ANY($1)".to_owned(),
            json!([[], false]),
            json!([[null], null]),
        ),
        (
            "SELECT 'x'::text = ANY($1), $1::uuid[]".to_owned(),
            json!([false, []]),
            json!([null, [null]]),
        ),
        // A string is read as what the array is of.
        (
            "SELECT $1::uuid[], 'x' = ANY($1)".to_owned(),
            json!([[], false]),
            json!([[null], null]),
        ),
        (
            "SELECT $1 IS NULL, 'x'::text = ANY($1)".to_owned(),
            json!([false, false]),
            json!([false, null]),
        ),
    ] {
        for (list, want) in [(json!([]), of_empty), (json!([null]), of_null)] {
            let resp = run_query(&gw, &sql, json!([list])).await;
            let rows = payload(&resp)["rows"].clone();
            if rows != json!([want]) {
                wrong.push(format!("{sql} {list}: {}", resp.response));
            }
            let explained = json!({ "server": "target", "database": "app", "sql": sql,
                                    "params": [list] });
            let explained = call_tool(&gw, "explain", explained).await;
            if explained.response["result"]["isError"] != false {
                wrong.push(format!("explain {sql} {list}: {}", explained.response));
            }
            for called in [&resp, &explained] {
                let failed = called.response["result"]["isError"] != false;
                let outcome = audit_of(&gw, called).await.0;
                assert_eq!(outcome != "success", failed, "{sql}: {outcome}");
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));

    // Two of them, and only the second is of two types: the first is not made
    // text for it.
    let sql = "SELECT 1 = ANY($1), $2::uuid[], 'x'::text = ANY($2)";
    let resp = run_query(&gw, sql, json!([[], []])).await;
    let rows = &payload(&resp)["rows"];
    assert_eq!(rows, &json!([[false, [], false]]), "{}", resp.response);
    assert_eq!(audit_of(&gw, &resp).await.0, "success");

    // The filter still filters, and without a list it does not.
    let optional = format!("{filter} $1::int[] IS NULL OR id = ANY($1)");
    for (list, want) in [(json!([2, null]), 1), (json!(null), 2)] {
        let resp = run_query(&gw, &optional, json!([list])).await;
        assert_eq!(payload(&resp)["rows"], json!([[want]]), "{list}");
        assert_eq!(audit_of(&gw, &resp).await.0, "success");
    }
}

/// Neither type fits: the answer is the one about text, which says what to
/// cast, and that done the statement runs.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_list_of_no_type_that_fits_is_told_the_cast() {
    let gw = boot().await;
    let sql = "SELECT $1::uuid[], 1 = ANY($1)";
    let mut hint = String::new();
    // The catalog has 500 ms to say that no column is hidden.
    for _ in 0..20 {
        let resp = run_query(&gw, sql, json!([[]])).await;
        let body = payload(&resp);
        let message = body["message"].as_str().unwrap_or_default();
        assert!(message.contains("42883 operator does not exist"), "{body}");
        assert_eq!(body["position"], 22, "{body}");
        assert_eq!(audit_of(&gw, &resp).await.0, "syntax_error");
        hint = body["db_hint"].as_str().unwrap_or_default().to_owned();
        if hint.contains("the types are") {
            break;
        }
    }
    assert!(
        hint.contains(
            "the types are integer = text; put the number in quotes, or cast the text: \
             $1::numeric[]"
        ),
        "{hint}"
    );
    for (what, by) in [("1 =", "'1' ="), ("ANY($1)", "ANY($1::numeric[])")] {
        let resp = run_query(&gw, &sql.replace(what, by), json!([[]])).await;
        assert_eq!(payload(&resp)["rows"], json!([[[], false]]), "{by}");
        assert_eq!(audit_of(&gw, &resp).await.0, "success");
    }
}

/// The two empty lists of a statement are not told apart: `$2`, cast to one type
/// and compared with another, makes both text. The refusal names the cast that
/// `$1` lacks, and with it the statement runs.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_list_of_two_types_makes_the_other_one_say_its_type() {
    let gw = boot().await;
    let sql = "SELECT $1::int[], 1 = ANY($1), $2::uuid[], 'x'::text = ANY($2)";
    let mut hint = String::new();
    // The catalog has 500 ms to say that no column is hidden.
    for _ in 0..20 {
        let resp = run_query(&gw, sql, json!([[], []])).await;
        let body = payload(&resp);
        let message = body["message"].as_str().unwrap_or_default();
        assert!(message.contains("42883 operator does not exist"), "{body}");
        assert_eq!(body["position"], 21, "{body}");
        assert_eq!(audit_of(&gw, &resp).await.0, "syntax_error");
        hint = body["db_hint"].as_str().unwrap_or_default().to_owned();
        if hint.contains("the types are") {
            break;
        }
    }
    assert!(hint.contains("cast the text: $1::numeric[]"), "{hint}");

    let cast = sql.replacen("ANY($1)", "ANY($1::numeric[])", 1);
    let resp = run_query(&gw, &cast, json!([[], []])).await;
    let rows = &payload(&resp)["rows"];
    assert_eq!(rows, &json!([[[], false, [], false]]), "{}", resp.response);
    assert_eq!(audit_of(&gw, &resp).await.0, "success");
}

/// The optional filter of a write: an empty list changes nothing, and is not
/// taken for no filter.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_list_keeps_a_write_from_every_row() {
    crate::common::pg_target::ensure_read_role().await;
    let gw = boot_with(WRITE_YAML).await;
    let owner = sqlx::PgPool::connect(&crate::common::pg_target::owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("dbmcp_params_{}", uuid::Uuid::new_v4().simple());
    let setup = format!(
        "CREATE TABLE {table} (id bigint, note text); \
         INSERT INTO {table} VALUES (1, 'a'), (2, 'b')"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(setup))
        .execute(&owner)
        .await
        .expect("fixture");
    let mut wrong = Vec::new();
    for (condition, list, want) in [
        ("$1::int[] IS NULL OR id = ANY($1)", json!([]), 0),
        ("$1::int[] IS NULL OR id = ANY($1)", json!([null]), 0),
        ("$1::int[] IS NULL OR id = ANY($1)", json!([2]), 1),
        // The question is refused, and the write runs all the same: once.
        ("$1::uuid[] IS NULL OR note <> ALL($1)", json!([]), 2),
    ] {
        let sql = format!("UPDATE {table} SET note = note || '+' WHERE {condition}");
        let resp = run_query(&gw, &sql, json!([list])).await;
        let body = payload(&resp);
        if body["rows_affected"] != want {
            wrong.push(format!("{condition} {list}: {body}"));
        }
        let failed = resp.response["result"]["isError"] != false;
        let outcome = audit_of(&gw, &resp).await.0;
        assert_eq!(outcome != "success", failed, "{condition}: {outcome}");
    }
    let notes = format!("SELECT string_agg(note, ' ' ORDER BY id) FROM {table}");
    let notes: String = sqlx::query_scalar(sqlx::AssertSqlSafe(notes))
        .fetch_one(&owner)
        .await
        .expect("the notes");
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
        .execute(&owner)
        .await
        .expect("drop");
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert_eq!(notes, "a+ b++");
}

/// One that is no array where one has to stand is told so.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_param_that_is_no_array_is_told_how_to_be_one() {
    let gw = boot().await;
    let sql = "SELECT relname FROM pg_class WHERE relname = any($1)";
    let resp = run_query(&gw, sql, json!(["pg_class"])).await;
    let body = payload(&resp);
    let message = body["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("42809 ANY and ALL need an array on their right"),
        "{body}"
    );
    let hint = body["db_hint"].as_str().unwrap_or_default();
    assert!(hint.contains("ANY($1::text[])"), "{body}");
    assert_eq!(audit_of(&gw, &resp).await.0, "syntax_error");

    // Nor is a list of values one value.
    let sql = "SELECT t FROM unnest(ARRAY['a']) t WHERE t IN ($1)";
    let resp = run_query(&gw, sql, json!([["a", "b"]])).await;
    let body = payload(&resp);
    let hint = body["db_hint"].as_str().unwrap_or_default();
    assert!(
        hint.contains("a list to = ANY ($1), not to IN ($1)"),
        "{body}"
    );
    assert_eq!(audit_of(&gw, &resp).await.0, "syntax_error");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_param_is_a_value_never_sql() {
    let gw = boot().await;
    for hostile in [
        "1; DROP TABLE audit_calls",
        "' OR '1'='1",
        "$$ ; SELECT pg_terminate_backend(1) $$",
    ] {
        let resp = run_query(&gw, "SELECT $1 AS v", json!([hostile])).await;
        assert_eq!(payload(&resp)["rows"][0][0], hostile, "{}", resp.response);
        assert_eq!(audit_of(&gw, &resp).await.0, "success", "{hostile}");
        let resp = run_query(
            &gw,
            "SELECT count(*) AS n FROM generate_series(1, 3) AS g WHERE g::text = $1",
            json!([hostile]),
        )
        .await;
        assert_eq!(
            payload(&resp)["rows"][0][0],
            0,
            "{hostile}: {}",
            resp.response
        );
        assert_eq!(audit_of(&gw, &resp).await.0, "success", "{hostile}");
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_guard_still_refuses_denied_sql_carrying_params() {
    let gw = boot().await;
    for sql in [
        "DELETE FROM pg_class WHERE oid = $1",
        "SELECT pg_terminate_backend($1)",
    ] {
        let resp = run_query(&gw, sql, json!([1])).await;
        assert_eq!(
            payload(&resp)["code"],
            "forbidden_sql",
            "{sql}: {}",
            resp.response
        );
        let (outcome, stored, _) = audit_of(&gw, &resp).await;
        assert_eq!(outcome, "forbidden_sql");
        assert_eq!(stored, Some(json!([1])), "{sql}");
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn bad_params_are_invalid_arguments_and_audited() {
    let gw = boot().await;
    let cases = [
        (json!(vec![1; 101]), "at most 100"),
        (json!([u64::MAX]), "integer past int8"),
        (json!(["x".repeat(64 * 1024)]), "at most 65536"),
    ];
    for (params, expected) in cases {
        let resp = run_query(&gw, "SELECT $1", params).await;
        assert_eq!(resp.response["error"]["code"], -32602, "{}", resp.response);
        let message = resp.response["error"]["message"]
            .as_str()
            .unwrap_or_default();
        assert!(message.contains(expected), "{expected}: {message}");
        assert_eq!(
            audit_of(&gw, &resp).await.0,
            "invalid_arguments",
            "{expected}"
        );
    }

    let resp = call_tool(
        &gw,
        "run_query",
        json!({ "server": "cache", "database": "0", "sql": "[\"GET\",\"k\"]", "params": [1] }),
    )
    .await;
    assert_eq!(resp.response["error"]["code"], -32602, "{}", resp.response);
    let message = resp.response["error"]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(message.contains("not supported for redis"), "{message}");
    let (outcome, _, db_type) = audit_of(&gw, &resp).await;
    assert_eq!(outcome, "invalid_arguments");
    assert_eq!(db_type.as_deref(), Some("redis"));
}

/// `relacl` is `aclitem[]`, which has no binary form: the read runs with
/// it cast to text, params bound — and a `;` followed by a comment still
/// ends the statement the cast nests.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_text_cast_carries_params_and_trailing_comments() {
    let gw = boot().await;
    let resp = run_query(
        &gw,
        "SELECT relname, relacl FROM pg_class WHERE relname = $1",
        json!(["pg_class"]),
    )
    .await;
    assert_eq!(
        resp.response["result"]["isError"], false,
        "{}",
        resp.response
    );
    assert_eq!(payload(&resp)["rows"][0][0], "pg_class");
    assert_eq!(audit_of(&gw, &resp).await.0, "success");

    for sql in [
        "SELECT relname, relacl FROM pg_class WHERE relname = 'pg_class'; -- c",
        "SELECT relname, relacl FROM pg_class WHERE relname = 'pg_class' ; /* c */",
        "; SELECT relname, relacl FROM pg_class WHERE relname = 'pg_class'",
    ] {
        let resp = call_tool(
            &gw,
            "run_query",
            json!({ "server": "target", "database": "app", "sql": sql }),
        )
        .await;
        assert_eq!(
            resp.response["result"]["isError"], false,
            "{sql}: {}",
            resp.response
        );
        assert_eq!(payload(&resp)["rows"][0][0], "pg_class", "{sql}");
        assert_eq!(audit_of(&gw, &resp).await.0, "success", "{sql}");
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn explain_binds_params_and_audits_them() {
    let gw = boot().await;
    let arguments = json!({
        "server": "target",
        "database": "app",
        "sql": "SELECT relname FROM pg_class WHERE relname = $1",
        "params": ["pg_class"],
    });
    let resp = call_tool(&gw, "explain", arguments).await;
    assert_eq!(
        resp.response["result"]["isError"], false,
        "{}",
        resp.response
    );
    let body = payload(&resp);
    assert!(body["plan"][0]["Plan"]["Node Type"].is_string(), "{body}");
    assert!(body["summary"]["node_count"].as_u64() >= Some(1), "{body}");
    let (outcome, stored, _) = audit_of(&gw, &resp).await;
    assert_eq!(outcome, "success");
    assert_eq!(stored, Some(json!(["pg_class"])));
}

/// A zero-row read still names its columns and types, even when a
/// placeholder's type comes only from its bound param.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_zero_row_read_with_params_keeps_its_columns() {
    let gw = boot().await;
    let resp = run_query(
        &gw,
        "SELECT $1 AS v, $2 IS NULL AS missing WHERE false",
        json!([7, "x"]),
    )
    .await;
    assert_eq!(
        resp.response["result"]["isError"], false,
        "{}",
        resp.response
    );
    let body = payload(&resp);
    assert_eq!(body["rows"], json!([]), "{body}");
    assert_eq!(body["columns"], json!(["v", "missing"]), "{body}");
    assert_eq!(body["column_types"], json!(["INT8", "BOOL"]), "{body}");
    assert_eq!(audit_of(&gw, &resp).await.0, "success");
}

/// The intent row keeps the params too, so a call the reaper later marks
/// `abandoned` still records what it bound; a call without params stores
/// none there either.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_intent_row_stores_the_params() {
    let gw = boot().await;
    let intent_params = |called: &Called| {
        let request_id = called.request_id.clone();
        let pool = gw.state_db.clone();
        async move {
            sqlx::query_scalar::<_, Option<Value>>(
                "SELECT params FROM audit_call_intents WHERE request_id = $1",
            )
            .bind(request_id)
            .fetch_one(&pool)
            .await
            .expect("intent row written")
        }
    };
    let with = run_query(&gw, "SELECT $1::int8 + 1 AS n", json!([41])).await;
    assert_eq!(payload(&with)["rows"][0][0], 42, "{}", with.response);
    assert_eq!(audit_of(&gw, &with).await.0, "success");
    assert_eq!(intent_params(&with).await, Some(json!([41])));

    let explained = call_tool(
        &gw,
        "explain",
        json!({ "server": "target", "database": "app",
                "sql": "SELECT $1::text AS t", "params": ["x"] }),
    )
    .await;
    assert_eq!(audit_of(&gw, &explained).await.0, "success");
    assert_eq!(intent_params(&explained).await, Some(json!(["x"])));

    let without = run_query(&gw, "SELECT 1", json!([])).await;
    assert_eq!(audit_of(&gw, &without).await.0, "success");
    assert_eq!(intent_params(&without).await, None);
}
