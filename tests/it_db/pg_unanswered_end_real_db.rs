//! What a call says when the end of its transaction is not answered. From the
//! moment a write's `COMMIT` is sent until its answer is read the change may
//! be in the target, so nothing may claim that it is not: not the deadline, a
//! cancel, a lost connection or a dropped request. A dry run never sends one.
//! A cut read has its rows by then, and they are the answer.
//! Target: `target-db` (`bin/dev up`), behind a relay that passes a message on
//! and then loses the answer.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::audit::intent::WRITE_MAY_HAVE_COMMITTED;
use db_mcp_gateway::exec::{
    Access, DbAdapter, ExecError, ExecQuery, ExecResult, PgAdapter, PoolSizing,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::pg_unnamed_statements_real_db::{Frames, connect_target};
use crate::common::audit::{find_audit, latest_audit};
use crate::common::gateway::{LoggedInGateway, spawn_logged_in};
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
use crate::common::pg_target::{
    PORT_PLACEHOLDER, TARGET_HOST, ensure_read_role, owner_url, server, target_port,
    writable_database,
};

const PATIENCE: Duration = Duration::from_secs(15);

/// 1 s for a statement, so 1.5 s for a call.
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
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only

permissions:
  - group: engineers
    grants:
      - server: target
        database: app
        action: query_write
        constraints: { statement_timeout_ms: 1000 }
"#;

/// What becomes of a connection once the armed message has passed.
#[derive(Debug, Clone, Copy)]
enum Then {
    /// Nothing comes back any more, and neither end is told.
    Silence,
    /// It is closed.
    HangUp,
}

/// A TCP forwarder to the target. A message of the gateway's that holds the
/// armed text still reaches the target; its answer does not come back.
struct Relay {
    port: u16,
    armed: Arc<Mutex<Option<(&'static str, Then)>>>,
    hits: Arc<AtomicUsize>,
}

impl Relay {
    async fn start() -> Self {
        let listener = TcpListener::bind((TARGET_HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let armed: Arc<Mutex<Option<(&'static str, Then)>>> = Arc::default();
        let hits: Arc<AtomicUsize> = Arc::default();
        let (arm, hit) = (armed.clone(), hits.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let (arm, hit) = (arm.clone(), hit.clone());
                tokio::spawn(async move {
                    let armed = |sent: &[u8]| {
                        let armed = *arm.lock().unwrap();
                        let (text, then) = armed?;
                        let passed = sent.windows(text.len()).any(|w| w == text.as_bytes());
                        passed.then(|| {
                            hit.fetch_add(1, Ordering::SeqCst);
                            then
                        })
                    };
                    Self::serve(client, armed).await;
                });
            }
        });
        Self { port, armed, hits }
    }

    fn arm(&self, text: &'static str, then: Then) {
        self.hits.store(0, Ordering::SeqCst);
        *self.armed.lock().unwrap() = Some((text, then));
    }

    fn disarm(&self) {
        *self.armed.lock().unwrap() = None;
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    async fn serve(mut client: TcpStream, armed: impl Fn(&[u8]) -> Option<Then>) {
        let mut server = connect_target(&client).await;
        let mut frames = Frames::from_client();
        let (mut asked, mut answered) = (vec![0u8; 65536], vec![0u8; 65536]);
        loop {
            tokio::select! {
                read = client.read(&mut asked) => {
                    let Ok(n @ 1..) = read else { return };
                    if server.write_all(&asked[..n]).await.is_err() {
                        return;
                    }
                    let sent = frames.feed(&asked[..n]);
                    match sent.iter().find_map(|frame| armed(&frame.raw)) {
                        None => {}
                        Some(Then::HangUp) => return,
                        Some(Then::Silence) => {
                            // Both stay open until the gateway closes its end.
                            while let Ok(1..) = client.read(&mut asked).await {}
                            return;
                        }
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(n @ 1..) = read else { return };
                    if client.write_all(&answered[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    async fn gateway(&self) -> LoggedInGateway {
        ensure_read_role().await;
        let user = MockUser {
            sub: format!("unanswered-{}", Uuid::new_v4().simple()),
            email: "unanswered@example.com".to_string(),
            groups: vec!["engineers".to_string()],
        };
        spawn_logged_in(
            &YAML.replace(PORT_PLACEHOLDER, &self.port.to_string()),
            user,
        )
        .await
    }
}

async fn adapter(port: u16, max_connections: u32) -> PgAdapter {
    ensure_read_role().await;
    let mut target = server();
    target.port = port;
    target.databases = vec![writable_database()];
    let sizing = PoolSizing {
        max_connections,
        ..PoolSizing::default()
    };
    PgAdapter::open(&target, &target.databases[0], sizing, DetachedTasks::new())
        .await
        .expect("target-db reachable; run `bin/dev up`")
}

fn query(sql: &str, access: Access, request_id: Uuid) -> ExecQuery<'_> {
    ExecQuery {
        sql,
        binds: &[],
        statement_timeout_ms: Some(1_000),
        row_limit: 10,
        access,
        dry_run: false,
        request_id,
    }
}

async fn read(a: &PgAdapter, sql: &str) -> Result<ExecResult, ExecError> {
    a.execute(query(sql, Access::ReadOnly, Uuid::new_v4()))
        .await
}

/// A table of the owner's holding one row, `x = 0`.
struct Counter {
    owner: PgPool,
    table: String,
}

impl Counter {
    async fn create() -> Self {
        let owner = PgPool::connect(&owner_url())
            .await
            .expect("target-db reachable; run `bin/dev up`");
        let table = format!("dbmcp_unanswered_{}", Uuid::new_v4().simple());
        let counter = Self { owner, table };
        let table = &counter.table;
        counter
            .run(format!(
                "CREATE TABLE {table} (x int); INSERT INTO {table} VALUES (0)"
            ))
            .await;
        counter
    }

    async fn run(&self, sql: String) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&self.owner)
            .await
            .unwrap_or_else(|err| panic!("{sql}: {err}"));
    }

    fn increment(&self) -> String {
        format!("UPDATE {} SET x = x + 1", self.table)
    }

    async fn x(&self) -> i32 {
        let sql = format!("SELECT x FROM {}", self.table);
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .fetch_one(&self.owner)
            .await
            .expect("x")
    }

    /// The change is seen a moment after its `COMMIT` was sent.
    async fn await_x(&self, want: i32) {
        let by = Instant::now() + PATIENCE;
        while self.x().await != want {
            assert!(Instant::now() < by, "x never became {want}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Wait until a `COMMIT` of `request_id`'s is at work, or none is.
    async fn await_commit(&self, request_id: Uuid, at_work: bool) {
        let by = Instant::now() + PATIENCE;
        loop {
            let committing: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE state = 'active' \
                 AND query = 'COMMIT' AND position($1 in application_name) > 0)",
            )
            .bind(request_id.simple().to_string())
            .fetch_one(&self.owner)
            .await
            .expect("pg_stat_activity");
            if committing == at_work {
                return;
            }
            assert!(Instant::now() < by, "a COMMIT at work: {committing}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn drop(self) {
        self.run(format!("DROP TABLE {} CASCADE", self.table)).await;
    }
}

/// `run_query` of `sql`: the body of its answer, and its audit row's outcome
/// and message.
async fn run_query(gw: &LoggedInGateway, sql: &str, dry_run: bool) -> (Value, String, String) {
    let arguments = json!({
        "server": "target", "database": "app", "sql": sql, "dry_run": dry_run
    });
    let response = call_tool(gw, "run_query", arguments).await;
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("{sql}: {response}"));
    let body: Value = serde_json::from_str(text).expect("JSON payload");
    let row = latest_audit(&gw.state_db, &gw.user_sub, "run_query", sql).await;
    assert_eq!(body["request_id"], row.request_id.as_str(), "{sql}: {body}");
    (
        body,
        row.outcome.as_str().to_string(),
        row.error_message.unwrap_or_default(),
    )
}

/// The write is in the target, and the gateway cannot know: neither the late
/// answer nor the lost connection is told as a statement that was stopped.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_write_whose_commit_is_not_answered_may_be_in() {
    let relay = Relay::start().await;
    let gw = relay.gateway().await;
    let counter = Counter::create().await;
    for (then, x) in [(Then::Silence, 1), (Then::HangUp, 2)] {
        relay.arm("COMMIT", then);
        let (body, outcome, audited) = run_query(&gw, &counter.increment(), false).await;
        assert_eq!(relay.hits(), 1, "{then:?}: {body}");
        relay.disarm();
        counter.await_x(x).await;
        assert_eq!(body["code"], "unavailable", "{then:?}: {body}");
        assert_eq!(body["write"], "unknown", "{then:?}: {body}");
        assert_eq!(body["retryable"], false, "{then:?}: {body}");
        assert_eq!(outcome, "unavailable", "{then:?}");
        for text in [body["message"].as_str().unwrap_or_default(), &audited] {
            assert!(text.contains(WRITE_MAY_HAVE_COMMITTED), "{then:?}: {text}");
        }
    }
    counter.drop().await;
}

/// A dry run whose `ROLLBACK` is not answered changed nothing: no `COMMIT` was
/// ever sent, and without one the target keeps nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dry_run_whose_rollback_is_not_answered_changed_nothing() {
    let relay = Relay::start().await;
    let gw = relay.gateway().await;
    let counter = Counter::create().await;
    for (then, code) in [(Then::Silence, "timeout"), (Then::HangUp, "unavailable")] {
        relay.arm("ROLLBACK", then);
        let (body, outcome, audited) = run_query(&gw, &counter.increment(), true).await;
        assert_eq!(relay.hits(), 1, "{then:?}: {body}");
        relay.disarm();
        assert_eq!(body["code"], code, "{then:?}: {body}");
        assert_eq!(body["write"], "not_applied", "{then:?}: {body}");
        assert_eq!(outcome, code, "{then:?}");
        assert!(!audited.contains(WRITE_MAY_HAVE_COMMITTED), "{audited}");
    }
    // Waits for the row's lock, so for the end of both transactions.
    counter.run(counter.increment()).await;
    assert_eq!(counter.x().await, 1, "neither dry run left its change");
    counter.drop().await;
}

/// Nobody is left to be told, so the audit row says it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_request_dropped_during_its_commit_is_audited_as_maybe_in() {
    let relay = Relay::start().await;
    let gw = Arc::new(relay.gateway().await);
    let counter = Counter::create().await;
    relay.arm("COMMIT", Then::Silence);
    let request = tokio::spawn({
        let (gw, sql) = (gw.clone(), counter.increment());
        async move { run_query(&gw, &sql, false).await }
    });
    let by = Instant::now() + PATIENCE;
    while relay.hits() == 0 {
        assert!(Instant::now() < by, "no COMMIT was sent");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    request.abort();
    let row = loop {
        if let Some(row) = find_audit(&gw.state_db, &gw.user_sub, "run_query").await {
            break row;
        }
        assert!(Instant::now() < by, "no audit row");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    counter.await_x(1).await;
    counter.drop().await;
    assert_eq!(row.outcome.as_str(), "cancelled");
    let audited = row.error_message.unwrap_or_default();
    assert!(audited.contains(WRITE_MAY_HAVE_COMMITTED), "{audited}");
}

/// A `COMMIT` can be at work for long, here in a deferred trigger, and the
/// server's `statement_timeout` does not run meanwhile. A cancel ends it, and
/// is told as one, of which the tools say that the write may be in. At the
/// deadline the gateway sends that cancel itself, and does not wait to see
/// what came of it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_commit_still_at_work_is_cancelled() {
    let counter = Counter::create().await;
    let table = &counter.table;
    counter
        .run(format!(
            "CREATE FUNCTION {table}_wait() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(60); RETURN NULL; END $$; \
             CREATE CONSTRAINT TRIGGER t AFTER UPDATE ON {table} \
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION {table}_wait()"
        ))
        .await;
    let a = adapter(target_port(), 2).await;
    let write = counter.increment();

    let request_id = Uuid::new_v4();
    let unhurried = ExecQuery {
        statement_timeout_ms: Some(20_000),
        ..query(&write, Access::ReadWrite, request_id)
    };
    let cancel = async {
        counter.await_commit(request_id, true).await;
        a.cancel_request(request_id).await
    };
    let (cancelled, found) = tokio::join!(a.execute(unhurried), cancel);

    let late_id = Uuid::new_v4();
    let late = a.execute(query(&write, Access::ReadWrite, late_id)).await;
    counter.await_commit(late_id, false).await;

    // Cancelled when its statement's time is over and its own is not yet.
    counter
        .run(format!(
            "CREATE OR REPLACE FUNCTION {table}_wait() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN PERFORM pg_sleep(0.4); \
             RAISE EXCEPTION 'cancelled' USING ERRCODE = 'query_canceled'; END $$"
        ))
        .await;
    let give_up_at = Instant::now() + Duration::from_secs(30);
    let between = loop {
        let brief = ExecQuery {
            statement_timeout_ms: Some(300),
            ..query(&write, Access::ReadWrite, Uuid::new_v4())
        };
        match a.execute(brief).await {
            // The answer came too late to be read: no measure.
            Err(ExecError::CommitIndeterminate) if Instant::now() < give_up_at => {}
            answer => break answer,
        }
    };

    let x = counter.x().await;
    counter
        .run(format!("DROP FUNCTION {}_wait() CASCADE", counter.table))
        .await;
    counter.drop().await;
    assert!(matches!(found, Ok(true)), "{found:?}");
    assert!(
        matches!(cancelled, Err(ExecError::Cancelled)),
        "{cancelled:?}"
    );
    assert!(
        matches!(late, Err(ExecError::CommitIndeterminate)),
        "{late:?}"
    );
    assert!(matches!(between, Err(ExecError::Cancelled)), "{between:?}");
    assert_eq!(x, 0, "the cancel undid them");
}

/// The rows of a cut read are complete before its transaction ends. When that
/// end is not answered they are returned all the same, at the deadline, and the
/// connection is closed: the next call does not wait for it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cut_read_keeps_its_rows_when_its_end_is_not_answered() {
    let relay = Relay::start().await;
    let a = adapter(relay.port, 1).await;
    let (short, long) = (
        "SELECT generate_series(1, 11)",
        "SELECT generate_series(1, 5000000)",
    );
    for (sql, text, then) in [
        (short, "ROLLBACK", Then::Silence),
        (short, "ROLLBACK", Then::HangUp),
        (long, "ROLLBACK", Then::Silence),
        (long, "pg_cancel_backend", Then::Silence),
    ] {
        let label = format!("{sql}, {text}: {then:?}");
        relay.arm(text, then);
        let started = Instant::now();
        let cut = read(&a, sql).await;
        let took = started.elapsed();
        assert!(relay.hits() > 0, "{label}: never sent");
        relay.disarm();
        let cut = cut.unwrap_or_else(|err| panic!("{label}, after {took:?}: {err:?}"));
        assert!(cut.truncated && cut.rows.len() == 10, "{label}: {cut:?}");
        assert!(took < Duration::from_secs(3), "{label} took {took:?}");

        let started = Instant::now();
        let next = read(&a, "SELECT 1").await;
        let took = started.elapsed();
        assert!(next.is_ok(), "after {label}: {next:?}");
        assert!(took < Duration::from_secs(2), "after {label}: {took:?}");
    }
}

/// `cancel_query` waits for an answer no longer than for a statement: 3 s on
/// each of the two tiers.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cancel_request_that_is_not_answered_ends_in_time() {
    let relay = Relay::start().await;
    let a = adapter(relay.port, 1).await;
    relay.arm("pg_cancel_backend", Then::Silence);
    let started = Instant::now();
    let unanswered = a.cancel_request(Uuid::new_v4()).await;
    let took = started.elapsed();
    assert!(
        matches!(unanswered, Err(ExecError::Timeout)),
        "{unanswered:?}"
    );
    assert!(took < Duration::from_secs(8), "waited {took:?}");
}

/// A cancel that is given up on while its connection is silent does not keep
/// that connection's place: two of them would leave no cancel a way out.
#[tokio::test]
#[serial_test::parallel(world)]
async fn silent_cancels_do_not_use_the_cancel_pool_up() {
    let relay = Relay::start().await;
    let a = adapter(relay.port, 2).await;
    relay.arm("pg_cancel_backend", Then::Silence);
    let long = "SELECT generate_series(1, 5000000)";
    let (one, other) = tokio::join!(read(&a, long), read(&a, long));
    assert!(relay.hits() >= 2, "both cancels were sent");
    relay.disarm();
    assert!(one.is_ok() && other.is_ok(), "{one:?}, {other:?}");
    let by = Instant::now() + PATIENCE;
    loop {
        match a.cancel_request(Uuid::new_v4()).await {
            Ok(found) => break assert!(!found, "nobody runs under this id"),
            Err(err) => assert!(Instant::now() < by, "no cancel gets out: {err:?}"),
        }
    }
}
