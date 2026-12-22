//! Real-DB evidence for the guard's refusal of two spellings that call
//! `pg_terminate_backend` without writing that call: a Unicode-escaped
//! identifier (Postgres decodes `U&"\0070g_terminate_backend"`), and the name
//! after a dot (`pid.pg_terminate_backend` is `pg_terminate_backend(pid)`,
//! `pid` being a function in FROM). The read role — shared by every identity
//! on the read tier — may terminate another session of the same role. So one
//! identity's read can kill another identity's query unless the guard refuses
//! the form.

use std::time::Duration;

use sqlx::postgres::PgPoolOptions;
use uuid::Uuid;

use crate::common::pg_target::{
    READ_ROLE, READ_ROLE_PASSWORD, TARGET_DB, TARGET_HOST, await_active_query, target_port,
    writable_adapter,
};
use db_mcp_gateway::exec::sql_guard::{Call, GuardError, check_sql};
use db_mcp_gateway::exec::{Access, DbAdapter, ExecQuery};

fn read_query(sql: &str) -> ExecQuery<'_> {
    ExecQuery {
        sql,
        binds: &[],
        statement_timeout_ms: None,
        row_limit: 10,
        access: Access::ReadOnly,
        dry_run: false,
        request_id: Uuid::new_v4(),
    }
}

/// Runs `terminate(pid)` on the unguarded read path while another identity's
/// query, on backend `pid`, sleeps; returns the statement once that query is
/// proven dead.
async fn kills_another_identitys_query(terminate: impl Fn(i32) -> String) -> String {
    let attacker = writable_adapter().await;

    // Another identity's query: same read role, its own backend.
    let url = format!(
        "postgres://{READ_ROLE}:{READ_ROLE_PASSWORD}@{TARGET_HOST}:{}/{TARGET_DB}",
        target_port()
    );
    let victim = PgPoolOptions::new()
        .max_connections(1)
        .connect(&url)
        .await
        .expect("victim connects as the read role");
    let mut victim_conn = victim.acquire().await.expect("victim connection");
    let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *victim_conn)
        .await
        .expect("victim pid");
    let marker = format!("victim-{}", Uuid::new_v4().simple());
    let victim_sql = format!("SELECT pg_sleep(20) /* {marker} */");
    let victim_query = tokio::spawn(async move {
        sqlx::query(sqlx::AssertSqlSafe(victim_sql))
            .execute(&mut *victim_conn)
            .await
            .map(|_| ())
    });
    await_active_query(&marker).await;

    let sql = terminate(pid);
    let result = attacker
        .execute(read_query(&sql))
        .await
        .expect("the unguarded read path runs it");
    assert_eq!(result.rows[0][0].as_str(), Some(READ_ROLE));
    assert_eq!(result.rows[0][1], serde_json::Value::Bool(true));

    let victim_outcome = tokio::time::timeout(Duration::from_secs(10), victim_query)
        .await
        .expect("victim ended long before its sleep")
        .expect("victim task joins");
    assert!(victim_outcome.is_err(), "victim's query was terminated");
    sql
}

fn assert_refused(sql: &str, expected: fn(&GuardError) -> bool) {
    for access in [Access::ReadOnly, Access::ReadWrite] {
        let refused = check_sql(sql, access).expect_err("refused");
        assert!(expected(&refused), "{access:?}: {sql:?}: {refused:?}");
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn unicode_escaped_terminate_kills_another_identitys_query_so_the_guard_refuses_it() {
    let sql = kills_another_identitys_query(|pid| {
        format!(r#"SELECT current_user::text, U&"\0070g_terminate_backend"({pid})"#)
    })
    .await;
    assert_refused(&sql, |refused| {
        matches!(refused, GuardError::UnicodeEscapedIdentifier(_))
    });
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn terminate_after_a_dot_kills_another_identitys_query_so_the_guard_refuses_it() {
    let sql = kills_another_identitys_query(|pid| {
        format!(
            "SELECT current_user::text, pid.pg_terminate_backend \
             FROM generate_series({pid}, {pid}) AS pid"
        )
    })
    .await;
    assert_refused(&sql, |refused| match refused {
        GuardError::DeniedFunction(call) => call.part == Call::AfterADot("pg_terminate_backend"),
        _ => false,
    });
}
