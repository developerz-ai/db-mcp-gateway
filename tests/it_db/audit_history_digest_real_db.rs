//! `audit_calls.sql_sha256` (migrations 0026/0027): every inserted row gets
//! the digest of its stored `sql` from the state DB itself — whichever
//! release or path wrote it — and a `get_query_history` hash lookup seeks
//! `audit_calls_history_sha_idx` instead of hashing the caller's history.

use std::num::NonZeroU32;

use db_mcp_gateway::audit::{self, AuditRow, HistoryQuery, OutcomeCode};
use db_mcp_gateway::state;
use db_mcp_gateway::state::audit::{HISTORY_BY_DIGEST_SQL, select_user_history};
use sqlx::Row as _;
use uuid::Uuid;

use crate::audit_state_support::ScratchDatabase;

fn has_digest_property(properties: &str, label: &str) -> bool {
    properties.lines().any(|line| {
        line.trim_start()
            .strip_prefix(label)
            .is_some_and(|value| value.contains("sql_sha256"))
    })
}

#[test]
#[serial_test::parallel(world)]
fn digest_property_matches_only_its_own_line() {
    let filtered = "Index Cond: (user_sub = $1)\nFilter: (sql_sha256 = $9)";
    assert!(!has_digest_property(filtered, "Index Cond:"));
    assert!(has_digest_property(filtered, "Filter:"));
    let indexed = "Index Cond: (sql_sha256 = $9)\nFilter: (user_sub = $1)";
    assert!(has_digest_property(indexed, "Index Cond:"));
    assert!(!has_digest_property(indexed, "Filter:"));
}

fn call(sub: &str, sql: &str) -> AuditRow {
    AuditRow {
        id: Uuid::new_v4(),
        request_id: Uuid::new_v4().to_string(),
        user_sub: sub.into(),
        user_email: "digest@example.com".into(),
        groups: vec![],
        tool: "run_query".into(),
        server: Some("prod".into()),
        database: Some("app".into()),
        sql: Some(sql.into()),
        reason: None,
        outcome: OutcomeCode::Success,
        elapsed_ms: Some(1),
        row_count: Some(1),
        truncated: Some(false),
        error_message: None,
        agent_client: None,
        ip: None,
        db_type: Some("postgres".into()),
        upstream_actor: None,
        upstream_run_id: None,
        rows_affected: None,
        sql_truncated: false,
        params: None,
        authorization_grants: None,
        permissions_version: None,
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn every_row_carries_its_digest_and_the_lookup_seeks_it() {
    // A database of its own: the plan below depends on the table's statistics,
    // and in the shared one those are of every other test's rows too.
    let scratch = ScratchDatabase::create().await;
    let connections = NonZeroU32::new(2).expect("non-zero");
    let p = state::connect(&scratch.url, connections)
        .await
        .expect("migrates");
    let sub = format!("digest-{}", Uuid::new_v4().simple());
    for sql in ["SELECT 1", "SELECT 2", "SELECT 1", "SELECT 'é'"] {
        audit::log(&p, &call(&sub, sql)).await.expect("row");
    }
    // A writer that knows nothing of the column — an older release.
    sqlx::query(
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, groups, tool, \
           server_name, database_name, sql, outcome) \
         VALUES (gen_random_uuid(), $1, $2, 'old@example.com', '[]', 'run_query', \
           'prod', 'app', 'SELECT 1', 'success')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(&sub)
    .execute(&p)
    .await
    .expect("legacy-shaped insert");

    let mismatched: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_calls WHERE user_sub = $1 \
           AND sql_sha256 IS DISTINCT FROM sha256(convert_to(sql, 'UTF8'))",
    )
    .bind(&sub)
    .fetch_one(&p)
    .await
    .expect("count");
    assert_eq!(mismatched, 0, "the DB fills the digest on every insert");

    let hash: String = sqlx::query_scalar("SELECT encode(sha256('SELECT 1'::bytea), 'hex')")
        .fetch_one(&p)
        .await
        .expect("hash");
    let page = select_user_history(
        &p,
        &HistoryQuery {
            user_sub: &sub,
            server: "prod",
            database: "app",
            upstream_run_id: None,
            sql_sha256: Some(&hash),
            since: None,
            before: None,
            limit: 10,
        },
    )
    .await
    .expect("history");
    assert_eq!(page.entries.len(), 3);
    assert!(
        page.entries
            .iter()
            .all(|e| e.sql_sha256.as_deref() == Some(hash.as_str()))
    );
    assert!(
        page.entries
            .windows(2)
            .all(|pair| pair[0].occurred_at >= pair[1].occurred_at)
    );

    // Give the planner a realistic history to cost against: on an empty
    // table every index is equally cheap and the choice is a coin toss. A
    // caller with hundreds of distinct statements is the case the digest
    // index exists for.
    sqlx::query(
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, groups, tool, \
           server_name, database_name, sql, outcome) \
         SELECT gen_random_uuid(), gen_random_uuid()::text, $1, 'digest@example.com', \
           '[]', 'run_query', 'prod', 'app', 'SELECT ' || n, 'success' \
         FROM generate_series(10, 409) AS n",
    )
    .bind(&sub)
    .execute(&p)
    .await
    .expect("seed a realistic history");
    sqlx::query("ANALYZE audit_calls")
        .execute(&p)
        .await
        .expect("analyze");

    let mut tx = p.begin().await.expect("tx");
    // The production statement, planned as a generic prepared plan (what a
    // cached sqlx statement runs after five executions): the digest must be
    // an index condition, or a rare hash still walks the caller's history.
    // Simple protocol: an extended-protocol prepare would demand the `$n`.
    let plan = sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "EXPLAIN (GENERIC_PLAN) {HISTORY_BY_DIGEST_SQL}"
    )))
    .fetch_all(&mut *tx)
    .await
    .expect("explain")
    .iter()
    .map(|row| row.try_get::<String, _>(0).expect("plan line"))
    .collect::<Vec<_>>()
    .join("\n");
    // EXPLAIN prints an operator's properties on the lines after its header,
    // so match each scan header with the properties that belong to it.
    let scans: Vec<_> = plan
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let index = ["audit_calls_history_idx", "audit_calls_history_sha_idx"]
                .into_iter()
                .find(|name| line.contains(name))?;
            let properties = plan
                .lines()
                .skip(i + 1)
                .take_while(|next| next.starts_with(" ") && !next.contains("->"))
                .collect::<Vec<_>>()
                .join("\n");
            Some((index, line.contains("Index Scan"), properties))
        })
        .collect();
    assert!(
        scans.iter().any(|&(index, is_index_scan, ref properties)| {
            index == "audit_calls_history_sha_idx"
                && is_index_scan
                && has_digest_property(properties, "Index Cond:")
        }),
        "{plan}"
    );
    assert!(
        !scans.iter().any(|&(index, _, ref properties)| {
            index == "audit_calls_history_idx" && has_digest_property(properties, "Filter:")
        }),
        "the digest must seek the sha index, not filter the whole history: {plan}"
    );
    let indexed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_indexes \
         WHERE tablename = 'audit_calls' AND indexname = 'audit_calls_history_sha_idx')",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("pg_indexes");
    assert!(indexed, "0027 index missing");
    tx.rollback().await.expect("rollback");

    p.close().await;
    scratch.drop_database().await;
}
