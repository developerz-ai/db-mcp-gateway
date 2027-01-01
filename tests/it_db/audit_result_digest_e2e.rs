//! Verify actual tool responses against the authoritative Postgres completion.
use std::io::Write;
use std::time::Duration;

use serde_json::value::RawValue;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

use crate::admin_o10_support::O10;
use crate::common::{
    audit::{assert_audit_outcome, calls_for_request},
    env::state_pool,
    pg_target,
};

const VERIFY: &str = "/admin/v1/audit/results/verify";
const TARGET: &str = "servers:
  - name: target
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases: [{ name: app, role: dbmcp_test_ro, password: ro-dev-only }]
permissions:
  - group: o10-admins
    grants:
      - { server: target, database: app, action: query_read, constraints: { row_limit: 2 } }
";

fn key(byte: &str) -> tempfile::NamedTempFile {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    writeln!(file, "{}", byte.repeat(32)).unwrap();
    file
}

fn keyring(active: Option<&str>, keys: &[(&str, &tempfile::NamedTempFile)]) -> String {
    let mut yaml = pg_target::config_yaml(TARGET);
    if !keys.is_empty() {
        yaml += "\nlogging:\n  result_digest:\n";
        if let Some(id) = active {
            yaml += &format!("    active_key_id: {id}\n");
        }
        yaml += "    keys:\n";
        for (id, file) in keys {
            yaml += &format!("      {id}: '${{FILE:{}}}'\n", file.path().display());
        }
    }
    yaml
}

async fn query(h: &O10, sql: &str) -> (String, String) {
    query_with_cap(h, sql, None).await
}

async fn query_with_cap(h: &O10, sql: &str, cap: Option<u32>) -> (String, String) {
    let mut arguments = json!({"server":"target","database":"app","sql":sql});
    if let Some(cap) = cap {
        arguments["max_cell_bytes"] = json!(cap);
    }
    let response = h
        .http()
        .post(format!("{}/mcp", h.url))
        .bearer_auth(&h.admin)
        .json(
            &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
                "name":"run_query","arguments":arguments
            }}),
        )
        .send()
        .await
        .unwrap();
    let id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = response.json().await.unwrap();
    (
        id,
        body["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

#[derive(serde::Deserialize)]
struct Saved<'a> {
    #[serde(borrow)]
    rows: &'a RawValue,
    truncated: bool,
}

async fn verify(h: &O10, bearer: Option<&str>, id: &str, rows: &str) -> reqwest::Response {
    let mut request = h
        .http()
        .post(format!("{}{VERIFY}", h.url))
        .header("content-type", "application/json")
        .body(format!(r#"{{"request_id":"{id}","rows":{rows}}}"#));
    if let Some(bearer) = bearer {
        request = request.bearer_auth(bearer);
    }
    request.send().await.unwrap()
}

async fn status(h: &O10, id: &str, rows: &str, expected: &str) {
    let response = verify(h, Some(&h.admin), id, rows).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"status":expected})
    );
}

async fn evidence(h: &O10, id: &str) -> (Option<usize>, Option<String>) {
    let (tag, key): (Option<Vec<u8>>, Option<String>) = sqlx::query_as(
        "SELECT result_digest, result_digest_key_id FROM audit_calls WHERE request_id = $1",
    )
    .bind(id)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    (
        tag.map(|b| {
            assert_eq!(b[0], 2);
            b.len()
        }),
        key,
    )
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn capped_and_empty_rows_verify_with_their_original_key() {
    pg_target::ensure_read_role().await;
    let old = key("a1");
    let new = key("b2");
    let pool = state_pool().await;
    let signed = O10::spawn_config(pool.clone(), &keyring(Some("old"), &[("old", &old)])).await;
    let (id, text) = query(
        &signed,
        "SELECT n FROM generate_series(1, 4) AS n ORDER BY n",
    )
    .await;
    let saved: Saved<'_> = serde_json::from_str(&text).unwrap();
    assert_audit_outcome(
        &signed.pool,
        &signed.admin_sub,
        "run_query",
        "success",
        "capped result",
    )
    .await;
    assert!(saved.truncated);
    assert_eq!(saved.rows.get(), "[[1],[2]]");
    assert!(!text.contains("result_digest"));
    assert_eq!(evidence(&signed, &id).await, (Some(33), Some("old".into())));
    status(&signed, &id, saved.rows.get(), "match").await;
    status(&signed, &id, "[ [1],\n [2] ]", "match").await;
    for different in ["[[1],[3]]", "[[2],[1]]", r#"[[1],["2"]]"#, "[[1],[2.0]]"] {
        status(&signed, &id, different, "mismatch").await;
    }
    assert_eq!(verify(&signed, None, &id, "[]").await.status(), 401);
    let nonadmin = signed
        .bearer(&format!("ordinary-{}", uuid::Uuid::new_v4()), &[])
        .await;
    assert_eq!(
        verify(&signed, Some(&nonadmin), &id, "[]").await.status(),
        403
    );
    assert_eq!(
        verify(&signed, Some(&signed.admin), &id, "[1]")
            .await
            .status(),
        400
    );
    assert_eq!(
        verify(&signed, Some(&signed.admin), "not-a-uuid", "[]")
            .await
            .status(),
        400
    );
    let extra = signed
        .http()
        .post(format!("{}{VERIFY}", signed.url))
        .bearer_auth(&signed.admin)
        .json(&json!({"request_id":id,"rows":[],"extra":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(extra.status(), 400);
    let (empty, text) = query(&signed, "SELECT 1 WHERE false").await;
    assert_eq!(
        serde_json::from_str::<Saved<'_>>(&text).unwrap().rows.get(),
        "[]"
    );
    assert_eq!(evidence(&signed, &empty).await.0, Some(33));
    status(&signed, &empty, "[]", "match").await;
    let sql = r#"SELECT repeat(chr(9) || chr(34) || chr(92) || 'é', 5000),
                        NULL::text, 1.2345678901234567::float8, '{"nested":[true,null,2]}'::json"#;
    for cap in [None, Some(256)] {
        let (rid, text) = query_with_cap(&signed, sql, cap).await;
        let rows = serde_json::from_str::<Saved<'_>>(&text).unwrap().rows;
        if cap.is_some() {
            assert!(rows.get().contains("$dbmcp_truncated"));
        } else {
            assert!(rows.get().len() > 16 * 1024);
        }
        status(&signed, &rid, rows.get(), "match").await;
    }
    let (failed, _) = query(&signed, "SELECT * FROM nonexistent_digest_fixture").await;
    assert_eq!(evidence(&signed, &failed).await, (None, None));

    let retained = O10::spawn_config(
        pool.clone(),
        &keyring(Some("new"), &[("old", &old), ("new", &new)]),
    )
    .await;
    status(&retained, &id, saved.rows.get(), "match").await;
    let removed = O10::spawn_config(pool.clone(), &keyring(Some("new"), &[("new", &new)])).await;
    status(
        &removed,
        &id,
        saved.rows.get(),
        "historical_key_unavailable",
    )
    .await;
    let off = O10::spawn_config(pool, &keyring(None, &[("old", &old)])).await;
    status(&off, &id, saved.rows.get(), "match").await;
    let (undigested, _) = query(&off, "SELECT 1").await;
    assert_eq!(evidence(&off, &undigested).await, (None, None));
    status(&off, &undigested, "[[1]]", "no_digest").await;
    status(&off, &uuid::Uuid::new_v4().to_string(), "[]", "no_digest").await;
    let default = O10::spawn_config(off.pool.clone(), &keyring(None, &[])).await;
    let (default_id, _) = query(&default, "SELECT 1").await;
    assert_eq!(evidence(&default, &default_id).await, (None, None));
    let params: Vec<Value> = sqlx::query_scalar(
        "SELECT params FROM audit_calls WHERE user_sub = $1 AND tool = 'admin.audit_result_verify'",
    )
    .bind(&retained.admin_sub)
    .fetch_all(&retained.pool)
    .await
    .unwrap();
    assert_eq!(params, vec![json!({"request_id":id})]);
    let export = signed
        .http()
        .get(format!("{}/admin/v1/audit/calls", signed.url))
        .query(&[("user", &signed.admin_sub)])
        .bearer_auth(&signed.admin)
        .send()
        .await
        .unwrap();
    assert_eq!(export.status(), 200);
    let export = export.text().await.unwrap();
    assert!(export.contains(&id));
    assert!(!export.contains("result_digest"));
    default.cleanup().await;
    off.cleanup().await;
    removed.cleanup().await;
    retained.cleanup().await;
    signed.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn evidence_transplanted_to_another_request_does_not_verify() {
    pg_target::ensure_read_role().await;
    let key = key("a1");
    let h = O10::spawn_config(state_pool().await, &keyring(Some("k"), &[("k", &key)])).await;
    let (first, _) = query(&h, "SELECT 1").await;
    let (second, _) = query(&h, "SELECT 2").await;
    status(&h, &first, "[[1]]", "match").await;
    status(&h, &second, "[[2]]", "match").await;
    sqlx::query(
        "UPDATE audit_calls AS destination SET result_digest = source.result_digest, \
         result_digest_key_id = source.result_digest_key_id FROM audit_calls AS source \
         WHERE destination.request_id = $1 AND source.request_id = $2",
    )
    .bind(&second)
    .bind(&first)
    .execute(&h.pool)
    .await
    .unwrap();
    status(&h, &second, "[[1]]", "mismatch").await;
    assert_audit_outcome(
        &h.pool,
        &h.admin_sub,
        "admin.audit_result_verify",
        "success",
        "transplanted evidence rejected",
    )
    .await;
    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn malformed_stored_evidence_audits_the_verification_failure() {
    pg_target::ensure_read_role().await;
    let key = key("a1");
    let h = O10::spawn_config(state_pool().await, &keyring(Some("k"), &[("k", &key)])).await;
    let (id, _) = query(&h, "SELECT 1").await;
    // A future/unknown version is permitted by the DB, but not interpretable here.
    let mut malformed = vec![0_u8; 33];
    malformed[0] = 255;
    sqlx::query("UPDATE audit_calls SET result_digest = $1 WHERE request_id = $2")
        .bind(malformed)
        .bind(&id)
        .execute(&h.pool)
        .await
        .unwrap();
    let response = verify(&h, Some(&h.admin), &id, "[[1]]").await;
    assert_eq!(response.status(), 500);
    let request_id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], "internal");
    assert!(body.get("status").is_none());
    assert_eq!(
        calls_for_request(&h.pool, &request_id).await,
        vec![("internal".into(), None)]
    );
    // Two authoritative completions for one request make the state lookup fail.
    let (duplicate, _) = query(&h, "SELECT 2").await;
    sqlx::query("UPDATE audit_calls SET request_id = $1 WHERE request_id = $2")
        .bind(&id)
        .bind(&duplicate)
        .execute(&h.pool)
        .await
        .unwrap();
    let response = verify(&h, Some(&h.admin), &id, "[[1]]").await;
    assert_eq!(response.status(), 500);
    let request_id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        response.json::<Value>().await.unwrap()["error"]["code"],
        "internal"
    );
    assert_eq!(
        calls_for_request(&h.pool, &request_id).await,
        vec![("internal".into(), None)]
    );
    assert_audit_outcome(
        &h.pool,
        &h.admin_sub,
        "run_query",
        "success",
        "query preceding malformed evidence",
    )
    .await;
    h.cleanup().await;
}

#[tokio::test]
#[serial_test::serial(world, state)]
async fn refused_audit_inserts_withhold_rows_and_verification_status() {
    pg_target::ensure_read_role().await;
    let key = key("a1");
    let h = O10::spawn_config(state_pool().await, &keyring(Some("k"), &[("k", &key)])).await;
    let (good, _) = query(&h, "SELECT 1").await;
    let trigger = format!("refuse_digest_{}", uuid::Uuid::new_v4().simple());
    let pool = &h.pool;
    let execute = |sql: String| async move {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(pool)
            .await
            .unwrap();
    };
    execute(format!(
        "CREATE FUNCTION {trigger}() RETURNS trigger LANGUAGE plpgsql AS \
        $$ BEGIN RAISE EXCEPTION 'result audit refused by test'; END $$"
    ))
    .await;
    execute(format!(
        "CREATE TRIGGER {trigger} BEFORE INSERT ON audit_calls FOR EACH ROW \
        WHEN (NEW.user_sub = '{}' AND (NEW.result_digest IS NOT NULL \
              OR NEW.tool = 'admin.audit_result_verify')) EXECUTE FUNCTION {trigger}()",
        h.admin_sub
    ))
    .await;
    let (failed, body) = query(&h, "SELECT 2").await;
    let refused = verify(&h, Some(&h.admin), &good, "[[1]]").await;
    sqlx::query("UPDATE audit_calls SET result_digest = $1 WHERE request_id = $2")
        .bind(vec![255_u8; 33])
        .bind(&good)
        .execute(&h.pool)
        .await
        .unwrap();
    let refused_failure = verify(&h, Some(&h.admin), &good, "[[1]]").await;
    execute(format!("DROP TRIGGER {trigger} ON audit_calls")).await;
    execute(format!("DROP FUNCTION {trigger}()")).await;
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["code"], "audit_unavailable");
    assert!(body.get("rows").is_none());
    assert_eq!(refused.status(), 503);
    let refused: Value = refused.json().await.unwrap();
    assert_eq!(refused["error"]["code"], "audit_unavailable");
    assert!(refused.get("status").is_none());
    assert_eq!(refused_failure.status(), 503);
    let refused_failure: Value = refused_failure.json().await.unwrap();
    assert_eq!(refused_failure["error"]["code"], "audit_unavailable");
    assert!(refused_failure.get("status").is_none());
    let completion: (String, Option<Vec<u8>>, Option<String>) = tokio::time::timeout(
        std::time::Duration::from_secs(5), async {
            loop {
                if let Some(row) = sqlx::query_as(
                    "SELECT outcome, result_digest, result_digest_key_id FROM audit_calls WHERE request_id = $1",
                ).bind(&failed).fetch_optional(&h.pool).await.unwrap() {
                    break row;
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        },
    ).await.unwrap();
    assert_eq!(completion, ("audit_unavailable".into(), None, None));
    assert_audit_outcome(
        &h.pool,
        &h.admin_sub,
        "run_query",
        "audit_unavailable",
        "result evidence insert refused",
    )
    .await;
    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn disconnected_signed_query_has_no_result_evidence() {
    pg_target::ensure_read_role().await;
    let key = key("a1");
    let h = O10::spawn_config(state_pool().await, &keyring(Some("k"), &[("k", &key)])).await;
    let marker = format!("digest-cancel-{}", uuid::Uuid::new_v4().simple());
    let sql = format!("SELECT pg_sleep(30) /* {marker} */");
    let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
        "name":"run_query","arguments":{"server":"target","database":"app","sql":sql}
    }})
    .to_string();
    let address = h.url.strip_prefix("http://").unwrap();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        h.admin,
        body.len(),
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    pg_target::await_active_query(&marker).await;
    drop(stream);

    let id: String = sqlx::query_scalar(
        "SELECT request_id FROM audit_call_intents WHERE user_sub = $1 AND tool = 'run_query'",
    )
    .bind(&h.admin_sub)
    .fetch_one(&h.pool)
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if !calls_for_request(&h.pool, &id).await.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("the disconnected request completes its audit");
    assert_audit_outcome(
        &h.pool,
        &h.admin_sub,
        "run_query",
        "cancelled",
        "signed query disconnected",
    )
    .await;
    assert_eq!(evidence(&h, &id).await, (None, None));
    h.cleanup().await;
}

#[tokio::test]
#[serial_test::serial(world, state)]
async fn disconnected_verification_audits_the_pending_evidence_read() {
    let h = O10::spawn().await;
    let subject = uuid::Uuid::new_v4().to_string();
    let mut lock = h.pool.begin().await.unwrap();
    let blocker: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    sqlx::query("LOCK TABLE audit_calls IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *lock)
        .await
        .unwrap();
    let body = json!({"request_id":subject,"rows":[]}).to_string();
    let address = h.url.strip_prefix("http://").unwrap();
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let request = format!(
        "POST {VERIFY} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        h.admin,
        body.len(),
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() \
                 AND query LIKE 'SELECT result_digest_key_id, result_digest FROM audit_calls%' \
                 AND $1 = ANY(pg_blocking_pids(pid)))",
            )
            .bind(blocker)
            .fetch_one(&h.pool)
            .await
            .unwrap();
            if pending {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("evidence read reached the state DB");
    drop(stream);
    // Keep the lookup pending until cancellation starts the fallback insert.
    let fallback =
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let pending: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() \
                 AND query LIKE 'INSERT INTO audit_calls %' \
                 AND $1 = ANY(pg_blocking_pids(pid)))",
            ).bind(blocker).fetch_one(&h.pool).await.unwrap();
                if pending {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await;
    lock.rollback().await.unwrap();
    let audited = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if h.admin_reads("admin.audit_result_verify").await > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await;
    assert!(
        fallback.is_ok(),
        "disconnect must start a cancellation audit while lookup is pending"
    );
    audited.expect("cancellation audit commits after the lock is released");
    assert_audit_outcome(
        &h.pool,
        &h.admin_sub,
        "admin.audit_result_verify",
        "cancelled",
        "verification disconnected during evidence lookup",
    )
    .await;
    let params: Vec<Value> = sqlx::query_scalar(
        "SELECT params FROM audit_calls WHERE user_sub = $1 AND tool = 'admin.audit_result_verify'",
    )
    .bind(&h.admin_sub)
    .fetch_all(&h.pool)
    .await
    .unwrap();
    assert_eq!(params, vec![json!({"request_id":subject})]);
    h.cleanup().await;
}
