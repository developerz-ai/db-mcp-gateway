//! What the audit path and `/readyz` do after the state DB has failed over or
//! restarted: connections made to a server that takes no writes are not kept,
//! and a pool full of broken ones costs no call its answer.

use std::num::NonZeroU32;
use std::time::Duration;

use crate::audit_state_support::{Fault, ScratchDatabase, StallProxy, close_all};
use crate::boot_binary::BinaryGateway;
use crate::common::audit::{calls_for_request, find_intent};
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder};
use crate::permissions_listener_liveness_real_db::{capture_logs, eventually};
use db_mcp_gateway::audit::{self, AuditRow, CallIntent, HistoryQuery, OutcomeCode};
use db_mcp_gateway::auth::{SessionStore, jwt};
use db_mcp_gateway::exec::Access;
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{Page, PermissionsRepo};
use sqlx::PgPool;
use tokio::time::timeout;
use uuid::Uuid;

/// One more than the tries an audit write gets.
const FOUR: NonZeroU32 = NonZeroU32::new(4).expect("4 is non-zero");

/// Far above what a call takes that meets no silence, far below the driver's
/// 30 minute connection lifetime.
const SOON: Duration = Duration::from_secs(10);

/// `READ_DEADLINE` (15 s) plus room for a loaded machine.
const READ_ENDS_BY: Duration = Duration::from_secs(25);

async fn write_intent(pool: &PgPool, request_id: Uuid, user_sub: &str) -> Result<(), String> {
    let intent = CallIntent {
        request_id,
        user_sub,
        user_email: "failover@example.com",
        tool: "run_query",
        server: "prod",
        database: "app",
        db_type: Some("postgres"),
        access: Access::ReadOnly,
        sql: Some("SELECT 1"),
        reason: None,
        upstream_actor: None,
        upstream_run_id: None,
    };
    timeout(SOON, audit::intent::record(pool, &intent))
        .await
        .expect("bounded")
        .map_err(|err| err.class())
}

async fn write_completion(pool: &PgPool, request_id: Uuid, user_sub: &str) -> Result<(), String> {
    let row = AuditRow {
        id: Uuid::new_v4(),
        request_id: request_id.to_string(),
        user_sub: user_sub.to_owned(),
        user_email: "failover@example.com".into(),
        groups: vec!["test".into()],
        tool: "run_query".into(),
        server: Some("prod".into()),
        database: Some("app".into()),
        sql: Some("SELECT 1".into()),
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
    };
    timeout(SOON, audit::log(pool, &row))
        .await
        .expect("bounded")
        .map_err(|err| err.class())
}

/// A pool whose server has failed over: its connections are gone, and new
/// ones reach a standby.
async fn on_a_standby() -> (ScratchDatabase, PgPool) {
    let mut scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, FOUR).await.expect("migrates");
    scratch.set_read_only(true).await;
    close_all(&pool).await;
    (scratch, pool)
}

/// After a failover the name can lead to the old primary, now a standby, for
/// a while. An intent is refused after one wait for the pool and the log says
/// why; the first one after the name is right again commits.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_read_only_state_db_refuses_intents_only_while_it_lasts() {
    let (mut scratch, pool) = on_a_standby().await;
    let (logs, _guard) = capture_logs();

    for _ in 0..2 {
        let refused = write_intent(&pool, Uuid::new_v4(), "failover").await;
        assert_eq!(refused, Err("pool_timed_out".into()));
    }
    let named = logs.count("error_class=io/ReadOnlyFilesystem");
    assert_eq!(named, 1, "one line for a failover, however many tries");

    scratch.set_read_only(false).await;
    let served = Uuid::new_v4();
    assert_eq!(write_intent(&pool, served, "failover").await, Ok(()));
    assert_eq!(write_completion(&pool, served, "failover").await, Ok(()));
    pool.close().await;
    scratch.drop_database().await;
}

/// How long a failover takes here.
const FAILOVER: Duration = Duration::from_secs(2);

/// The completion of a call that has run waits a failover out: its caller must
/// not hear `audit_unavailable` about a write that is in the target. This one
/// takes longer than the wait for the pool that an intent gives up after.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_completion_outlasts_a_failover() {
    let (mut scratch, pool) = on_a_standby().await;
    let request_id = Uuid::new_v4();
    let failover = async {
        tokio::time::sleep(state::ACQUIRE_TIMEOUT + Duration::from_secs(1)).await;
        scratch.set_read_only(false).await;
    };
    let (written, ()) = tokio::join!(write_completion(&pool, request_id, "failover"), failover);
    assert_eq!(written, Ok(()));
    let rows = calls_for_request(&pool, &request_id.to_string()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    pool.close().await;
    scratch.drop_database().await;
}

/// So it does when each try is refused in milliseconds, which leaves the
/// driver nothing to wait for: a proxy in front of the state DB takes the
/// connection, finds no server and closes it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_completion_outlasts_refusals_that_come_at_once() {
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let user = format!("failover-{}", Uuid::new_v4().simple());
    let (pool, request_id) = (just_used(&proxy).await, Uuid::new_v4());
    let (logs, _guard) = capture_logs();
    proxy.refuse(true);
    let failover = async {
        tokio::time::sleep(FAILOVER).await;
        proxy.refuse(false);
    };
    let (written, ()) = tokio::join!(write_completion(&pool, request_id, &user), failover);
    assert_eq!(written, Ok(()));
    let said = logs.count("did not serve a call");
    assert_eq!(said, 1, "one line for a call, however many tries");
    let rows = calls_for_request(&direct, &request_id.to_string()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    delete_audit_calls(&direct, &user).await;
}

/// A pooler answers for a server it cannot reach with an error of its own,
/// and passes on the server's refusal of its login. Neither is about the
/// statement: the next try is served once the pooler has a server again.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_poolers_own_error_costs_no_call_its_answer() {
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let user = format!("failover-{}", Uuid::new_v4().simple());
    for (severity, sqlstate) in [
        ("FATAL", "58000"),
        ("FATAL", "3D000"),
        ("FATAL", "28P01"),
        ("ERROR", "58000"),
    ] {
        let label = format!("{severity} {sqlstate}");
        let fault = Fault::PoolerError(severity, sqlstate);
        let (pool, request_id) = (just_used(&proxy).await, Uuid::new_v4());

        proxy.when_sent("INSERT INTO audit_call_intents", fault);
        let written = write_intent(&pool, request_id, &user).await;
        assert_eq!(written, Ok(()), "{label}: intent");
        assert!(proxy.fault_met(), "{label}: intent");

        proxy.when_sent("INSERT INTO audit_calls", fault);
        let written = write_completion(&pool, request_id, &user).await;
        assert_eq!(written, Ok(()), "{label}: completion");
        assert!(proxy.fault_met(), "{label}: completion");
        let rows = calls_for_request(&direct, &request_id.to_string()).await;
        assert_eq!(rows.len(), 1, "{label}: {rows:?}");

        proxy.when_sent("FROM sessions WHERE", fault);
        let session = state::sessions::fetch(&pool, Uuid::new_v4()).await;
        assert!(matches!(session, Ok(None)), "{label}: {session:?}");
        assert!(proxy.fault_met(), "{label}: read");
    }
    delete_audit_calls(&direct, &user).await;
}

/// The intent commits and the answer is lost. The next try finds its own row
/// there, which is what the call was asked for: refused, a call whose intent
/// is durable would not run.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_intent_whose_answer_is_lost_is_written_once_and_accepted() {
    let user: &str = format!("failover-{}", Uuid::new_v4().simple()).leak();
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let (pool, request_id) = (just_used(&proxy).await, Uuid::new_v4());
    // Among the bound values, so in the message that runs the statement.
    proxy.when_sent(user, Fault::LoseAnswer);
    assert_eq!(write_intent(&pool, request_id, user).await, Ok(()));
    assert!(proxy.fault_met());
    let met_its_row = proxy.conns().iter().any(|conn| conn.has_heard("23505"));
    assert!(met_its_row, "the first try did not commit");
    let written = find_intent(&direct, &request_id.to_string()).await;
    assert_eq!(written.as_deref(), Some("read"));
    delete_audit_calls(&direct, user).await;
}

/// The standby lags: it has not heard of a session opened just before the
/// failover. That session is not an unknown one, and a replica that took it
/// for one would go on refusing it after the failover.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_session_that_a_standby_has_not_heard_of_is_not_refused() {
    const LASTS: Duration = Duration::from_secs(600);
    let mut scratch = ScratchDatabase::create().await;
    let pool = state::connect(&scratch.url, FOUR).await.expect("migrates");
    sqlx::raw_sql(
        "CREATE SCHEMA standby; \
         CREATE TABLE standby.sessions (LIKE public.sessions INCLUDING ALL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    // Opened on another replica, so that this one has yet to look it up.
    let session = SessionStore::new(pool.clone())
        .create("failover", "failover@example.com", &[], LASTS, None)
        .await
        .expect("create session");
    let gw = GatewayBuilder::new(EMPTY_YAML).spawn(pool.clone()).await;
    let key = &gw.auth_config.session_signing_key;
    let bearer = jwt::issue(key, session.id, "failover", LASTS).expect("jwt");
    let list_tools = || async {
        let request = reqwest::Client::new()
            .post(format!("{}/mcp", gw.url))
            .bearer_auth(&bearer)
            .json(&serde_json::json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
        request.send().await.expect("answers").status().as_u16()
    };

    scratch.alter("SET search_path = standby").await;
    scratch.set_read_only(true).await;
    close_all(&pool).await;
    assert_eq!(list_tools().await, 503);
    scratch.set_read_only(false).await;
    scratch.alter("RESET search_path").await;
    assert_eq!(list_tools().await, 200, "the replica remembered an answer");
    pool.close().await;
    scratch.drop_database().await;
}

/// A gateway that starts in the middle of a failover says what is wrong and
/// waits for the primary. It copes, so its default log holds no `ERROR`, and
/// one line for each try at booting, not one for each connection turned away.
#[tokio::test(flavor = "multi_thread")]
#[serial_test::parallel(world)]
async fn boot_waits_for_a_read_only_state_db_and_names_it() {
    let mut scratch = ScratchDatabase::create().await;
    scratch.set_read_only(true).await;
    let mut gateway = BinaryGateway::spawn(
        "servers: []\npermissions: []\n",
        &[
            ("STATE_DB_URL", &scratch.url),
            ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "60"),
            // Empty: the default filter.
            ("RUST_LOG", ""),
        ],
    );
    let retry = gateway
        .await_record(Duration::from_secs(30), |record| {
            record["message"] == "state DB not reachable yet; retrying"
        })
        .await;
    let class = retry.map(|record| record["error_class"].clone());
    assert_eq!(
        class,
        Some("io/ReadOnlyFilesystem".into()),
        "{:#?}",
        gateway.lines()
    );
    scratch.set_read_only(false).await;
    gateway.wait_listening().await;
    let records = gateway.records();
    let said = |what: &str| {
        let holds = |record: &&serde_json::Value| record.to_string().contains(what);
        records.iter().filter(holds).count()
    };
    assert_eq!(said("\"level\":\"ERROR\""), 0, "{records:#?}");
    let turned_away = said("takes no writes");
    assert!(turned_away >= 1, "{records:#?}");
    assert!(turned_away <= said("not reachable yet") + 1, "{records:#?}");
    drop(gateway);
    scratch.drop_database().await;
}

/// A gateway that cannot write an audit row can serve nothing, whatever it can
/// still read.
#[tokio::test]
#[serial_test::parallel(world)]
async fn readyz_is_not_ready_on_a_read_only_state_db() {
    let (mut scratch, pool) = on_a_standby().await;
    let gw = GatewayBuilder::new(EMPTY_YAML).spawn(pool).await;
    let readyz = || async {
        let answer = reqwest::get(format!("{}/readyz", gw.url)).await;
        answer.expect("answers").status().as_u16()
    };

    // The first probe may still run while the first answer is given.
    for _ in 0..5 {
        assert_eq!(readyz().await, 503);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    scratch.set_read_only(false).await;
    eventually("ready once the state DB takes writes", || async {
        readyz().await == 200
    })
    .await;
    gw.state_db.close().await;
    scratch.drop_database().await;
}

/// Four pooled connections, all used a moment ago, so that the pool hands them
/// out without asking.
async fn just_used(proxy: &StallProxy) -> PgPool {
    let pool = state::connect(&proxy.url(&state_db_url()), FOUR)
        .await
        .expect("connects through the proxy");
    let mut in_use = Vec::new();
    for _ in 0..FOUR.get() {
        in_use.push(pool.acquire().await.expect("a connection"));
    }
    drop(in_use);
    eventually("all four are idle", || async { pool.num_idle() == 4 }).await;
    pool
}

/// A quick restart breaks every pooled connection at once, more of them than a
/// call has tries. The first call of any kind after it is served.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_first_call_after_a_restart_is_served() {
    let (proxy, direct) = (StallProxy::start().await, state_pool().await);
    let user = format!("failover-{}", Uuid::new_v4().simple());

    let pool = just_used(&proxy).await;
    proxy.cut();
    let session = state::sessions::fetch(&pool, Uuid::new_v4()).await;
    assert!(matches!(session, Ok(None)), "{session:?}");

    let pool = just_used(&proxy).await;
    proxy.cut();
    let grants = PgPermissionsRepo::new(pool)
        .live_grants_for_sub(&user)
        .await;
    assert!(matches!(&grants, Ok(live) if live.is_empty()), "{grants:?}");

    let (pool, request_id) = (just_used(&proxy).await, Uuid::new_v4());
    proxy.cut();
    assert_eq!(write_intent(&pool, request_id, &user).await, Ok(()));
    assert!(
        find_intent(&direct, &request_id.to_string())
            .await
            .is_some()
    );

    let pool = just_used(&proxy).await;
    proxy.cut();
    assert_eq!(write_completion(&pool, request_id, &user).await, Ok(()));
    let rows = calls_for_request(&direct, &request_id.to_string()).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    delete_audit_calls(&direct, &user).await;
}

/// The connections break, or carry nothing any more and say so to nobody, and
/// more calls come at once than there were connections. The reads and the
/// logout that meet a silent one are not left waiting for it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn calls_that_meet_lost_connections_together_are_served() {
    let proxy = StallProxy::start().await;
    let user = format!("failover-{}", Uuid::new_v4().simple());
    let query = HistoryQuery {
        user_sub: &user,
        server: "prod",
        database: "app",
        upstream_run_id: None,
        sql_sha256: None,
        since: None,
        before: None,
        limit: 1,
    };
    let page = Page::new(Some(1), None);
    for lose in [StallProxy::cut, StallProxy::drop_silently] {
        let pool = just_used(&proxy).await;
        let repo = PgPermissionsRepo::new(pool.clone());
        let sessions = SessionStore::new(pool.clone());
        lose(&proxy);
        let calls = async {
            tokio::join!(
                state::sessions::fetch(&pool, Uuid::new_v4()),
                state::audit::select_user_history(&pool, &query),
                repo.live_grants_for_sub(&user),
                repo.list_users(page),
                repo.list_databases(page),
                sessions.revoke_all_for_sub(&user),
            )
        };
        let (session, history, grants, users, databases, logout) =
            timeout(SOON, calls).await.expect("bounded");
        assert!(session.expect("session").is_none());
        assert!(history.expect("history").entries.is_empty());
        assert!(grants.expect("grants").is_empty());
        users.expect("users");
        databases.expect("databases");
        assert_eq!(logout.expect("logout"), 0);
    }
}

/// `whoami` reads the caller's session outside the deadline of the bearer
/// check: on a connection gone silent it waited for the request timeout.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_session_read_ends_when_the_state_db_falls_silent() {
    let proxy = StallProxy::start().await;
    let pool = just_used(&proxy).await;
    proxy.stall();
    let session = timeout(READ_ENDS_BY, state::sessions::fetch(&pool, Uuid::new_v4()))
        .await
        .expect("the read gives up by itself");
    assert!(session.is_err(), "{session:?}");
}

/// The export reads in a task of its own, which no request timeout ends. A
/// connection that only breaks does not interrupt it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_audit_export_ends_when_the_state_db_falls_silent() {
    let proxy = StallProxy::start().await;
    let h = crate::admin_o10_support::O10::spawn_with(just_used(&proxy).await).await;
    let (call, user) = (Uuid::new_v4(), format!("export-{}", Uuid::new_v4()));
    write_completion(&h.pool, call, &user).await.expect("a row");
    let export = async || {
        reqwest::Client::new()
            .get(format!("{}/admin/v1/audit/calls?user={user}", h.url))
            .bearer_auth(&h.admin)
            .send()
            .await
            .expect("headers arrive")
            .text()
            .await
            .expect("the body ends")
    };
    for (fault, interrupted) in [(Fault::GoSilent, true), (Fault::LoseAnswer, false)] {
        // Only the export's own query names its page this way.
        proxy.when_sent("framed AS (SELECT", fault);
        let body = timeout(READ_ENDS_BY, export())
            .await
            .expect("the export gives up by itself");
        assert!(proxy.fault_met());
        let said_so = body.contains("audit stream interrupted");
        assert_eq!(said_so, interrupted, "{body}");
        let rows = body.matches(&call.to_string()).count();
        assert_eq!(rows, usize::from(!interrupted), "{body}");
    }
    delete_audit_calls(&h.pool, &user).await;
    assert_eq!(h.admin_reads("admin.audit_calls").await, 2, "audited");
    h.cleanup().await;
}

/// Every connection the pool may have is still waiting to open. That is not a
/// pool busy serving: a gateway under load would stay ready for the whole
/// outage.
#[tokio::test]
#[serial_test::parallel(world)]
async fn readyz_is_not_ready_while_every_connection_waits_for_the_state_db() {
    let (mut scratch, pool) = on_a_standby().await;
    let gw = GatewayBuilder::new(EMPTY_YAML).spawn(pool.clone()).await;
    let calls: Vec<_> = (0..FOUR.get())
        .map(|_| {
            let pool = pool.clone();
            tokio::spawn(async move { pool.acquire().await.is_ok() })
        })
        .collect();
    eventually("the pool is at its limit", || async {
        pool.size() == FOUR.get()
    })
    .await;
    for _ in 0..3 {
        let answer = reqwest::get(format!("{}/readyz", gw.url)).await;
        assert_eq!(answer.expect("answers").status(), 503);
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    scratch.set_read_only(false).await;
    for call in calls {
        assert!(call.await.expect("no panic"), "served after the failover");
    }
    pool.close().await;
    scratch.drop_database().await;
}
