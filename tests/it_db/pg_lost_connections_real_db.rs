//! Target connections that die under the pool, against `target-db` (`bin/dev
//! up`): one the server closed while it sat idle, one whose link went silent,
//! idle or under a call, one a dropped call left mid-statement. None may cost
//! a call it did not carry, and none may keep its place in the pool.

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use uuid::Uuid;

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::exec::{
    Access, DbAdapter, ExecError, ExecQuery, ExecResult, PgAdapter, PoolSizing,
};

use super::pg_unnamed_statements_real_db::connect_target;
use crate::common::log_capture::BufWriter;
use crate::common::pg_target::{
    TARGET_HOST, ensure_read_role, owner_url, server, writable_database,
};

const PATIENCE: Duration = Duration::from_secs(30);

fn query(sql: &str, access: Access) -> ExecQuery<'_> {
    ExecQuery {
        sql,
        binds: &[],
        statement_timeout_ms: Some(10_000),
        row_limit: 10,
        access,
        dry_run: false,
        request_id: Uuid::new_v4(),
    }
}

async fn owner() -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`")
}

async fn exec(owner: &PgPool, sql: String) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
        .execute(owner)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

fn pid(answer: Result<ExecResult, ExecError>) -> i32 {
    let answer = answer.expect("the call succeeds");
    let pid = answer.rows[0][0].as_i64().expect("a pid");
    i32::try_from(pid).expect("a pid")
}

/// End `pids` as an administrator, a failover or an idle timeout would, and
/// wait until they are gone.
async fn terminate(owner: &PgPool, pids: &[i32]) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left: i64 = sqlx::query_scalar(
            "SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE pid = ANY($1)",
        )
        .bind(pids)
        .fetch_one(owner)
        .await
        .expect("terminate");
        if left == 0 {
            return;
        }
        assert!(Instant::now() < deadline, "backends never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Leave exactly `n` connections in `access`'s pool, all idle and reset, and
/// return their backends. The pool's maximum is `n`.
async fn idle_connections(a: &PgAdapter, owner: &PgPool, access: Access, n: usize) -> Vec<i32> {
    let deadline = Instant::now() + PATIENCE;
    let held = "SELECT pg_backend_pid(), pg_sleep(0.3)";
    let pids = loop {
        let held = (0..n).map(|_| a.execute(query(held, access)));
        let answers = futures::future::join_all(held).await;
        let mut pids: Vec<i32> = answers.into_iter().map(pid).collect();
        pids.sort_unstable();
        pids.dedup();
        // Fewer when a login took longer than the others were held.
        if pids.len() == n {
            break pids;
        }
        assert!(Instant::now() < deadline, "never {n} at once: {pids:?}");
    };
    loop {
        let reset: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE pid = ANY($1) AND state = 'idle' AND query LIKE 'RESET ALL%'",
        )
        .bind(&pids)
        .fetch_one(owner)
        .await
        .expect("activity");
        if usize::try_from(reset) == Ok(n) {
            break;
        }
        assert!(Instant::now() < deadline, "{reset} of {n} were reset");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The pool pings each once more before it counts as idle.
    tokio::time::sleep(Duration::from_millis(100)).await;
    pids
}

/// Every connection of the pool closed by the server while idle: the next
/// call, a read or a write, finds that out and runs on a new one, once.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_call_survives_connections_the_server_closed_while_idle() {
    ensure_read_role().await;
    let owner = owner().await;
    let mut target = server();
    target.databases = vec![writable_database()];
    let sizing = PoolSizing {
        max_connections: 3,
        ..PoolSizing::default()
    };
    let a = PgAdapter::open(&target, &target.databases[0], sizing, DetachedTasks::new())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let logs = BufWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // One line for each idle connection a call met and gave up on.
    let met = || {
        let lost = "an idle target connection was lost";
        logs.contents().matches(lost).count()
    };
    let table = format!("dbmcp_lost_{}", Uuid::new_v4().simple());
    exec(
        &owner,
        format!("CREATE TABLE {table} (x int); INSERT INTO {table} VALUES (0)"),
    )
    .await;

    let mut outcomes = Vec::new();
    for access in [Access::ReadOnly, Access::ReadWrite] {
        let pids = idle_connections(&a, &owner, access, 3).await;
        terminate(&owner, &pids).await;
        let met_before = met();
        let after = pid(a.execute(query("SELECT pg_backend_pid()", access)).await);
        outcomes.push((pids, after, met() - met_before));
    }
    let own = idle_connections(&a, &owner, Access::ReadWrite, 3).await;
    terminate(&owner, &own).await;
    let met_before = met();
    let write = format!("UPDATE {table} SET x = x + 1");
    let written = a.execute(query(&write, Access::ReadWrite)).await;
    let met_by_write = met() - met_before;
    let x: i32 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT x FROM {table}")))
        .fetch_one(&owner)
        .await
        .expect("x");
    exec(&owner, format!("DROP TABLE {table}")).await;

    for (pids, after, met) in outcomes {
        assert!(!pids.contains(&after), "{after} was closed: {pids:?}");
        assert_eq!(met, 3, "the call tried each idle one");
    }
    assert_eq!(met_by_write, 3, "and so did the write");
    assert_eq!(written.expect("the write").rows_affected, Some(1));
    assert_eq!(x, 1, "the write ran once");
}

/// A TCP forwarder to the target whose open connections can go silent: no
/// byte passes any more, and neither end is told.
struct Link {
    port: u16,
    epoch: watch::Sender<u32>,
}

impl Link {
    async fn start() -> Self {
        let listener = TcpListener::bind((TARGET_HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (epoch, seen) = watch::channel(0);
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(Self::serve(client, seen.clone()));
            }
        });
        Self { port, epoch }
    }

    async fn serve(mut client: TcpStream, mut epoch: watch::Receiver<u32>) {
        epoch.mark_unchanged();
        let mut server = connect_target(&client).await;
        tokio::select! {
            biased;
            // Both sockets stay open until the test ends.
            _ = epoch.changed() => std::future::pending::<()>().await,
            _ = tokio::io::copy_bidirectional(&mut client, &mut server) => {}
        }
    }

    fn silence(&self) {
        self.epoch.send_modify(|epoch| *epoch += 1);
    }

    async fn adapter(&self, max_connections: u32) -> Arc<PgAdapter> {
        ensure_read_role().await;
        let mut target = server();
        target.port = self.port;
        target.databases = vec![writable_database()];
        let sizing = PoolSizing {
            max_connections,
            ..PoolSizing::default()
        };
        let a = PgAdapter::open(&target, &target.databases[0], sizing, DetachedTasks::new()).await;
        Arc::new(a.expect("adapter over the link"))
    }
}

/// Every idle connection forgotten by a NAT or a firewall, neither end told:
/// the first call after, a read or a write, waits for an answer once, not
/// once per connection, and runs on a new one, once.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_call_survives_idle_connections_that_went_silent() {
    let owner = owner().await;
    let link = Link::start().await;
    let a = link.adapter(4).await;
    let table = format!("dbmcp_silent_{}", Uuid::new_v4().simple());
    exec(
        &owner,
        format!("CREATE TABLE {table} (x int); INSERT INTO {table} VALUES (0)"),
    )
    .await;

    let write = format!("UPDATE {table} SET x = x + 1");
    let mut outcomes = Vec::new();
    for (sql, access) in [
        ("SELECT 1", Access::ReadOnly),
        (write.as_str(), Access::ReadWrite),
    ] {
        idle_connections(&a, &owner, access, 4).await;
        link.silence();
        let started = Instant::now();
        let answer = a.execute(query(sql, access)).await;
        outcomes.push((sql, answer, started.elapsed()));
    }
    let x: i32 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT x FROM {table}")))
        .fetch_one(&owner)
        .await
        .expect("x");
    exec(&owner, format!("DROP TABLE {table}")).await;

    for (sql, answer, took) in outcomes {
        answer.unwrap_or_else(|err| panic!("{sql}, after {took:?}: {err:?}"));
        assert!(took > Duration::from_secs(1), "{sql} met none: {took:?}");
        // 2 s for all four; one after the other they would take 8.
        assert!(took < Duration::from_secs(5), "{sql} took {took:?}");
    }
    assert_eq!(x, 1, "the write ran once");
}

/// A call that gives up on a silent connection leaves the good ones to the
/// pool: they are tested, not closed.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_silent_connection_does_not_cost_the_pool_the_others() {
    let owner = owner().await;
    let link = Link::start().await;
    let a = link.adapter(2).await;
    let idle = idle_connections(&a, &owner, Access::ReadOnly, 2).await;
    terminate(&owner, &idle[..1]).await;
    // The link passes the end of that one on before the other goes silent.
    tokio::time::sleep(Duration::from_millis(100)).await;
    link.silence();
    let timed = || async {
        let started = Instant::now();
        let own = "SELECT pg_backend_pid()";
        let backend = pid(a.execute(query(own, Access::ReadOnly)).await);
        (started.elapsed(), backend)
    };
    // Each takes one of the two: the call on the closed one opens another at
    // once and is done with it long before the call on the silent one is.
    let (one, other) = tokio::join!(timed(), timed());
    let ((_, good), (waited, _)) = (one.min(other), one.max(other));
    assert!(waited > Duration::from_secs(1), "none met it: {waited:?}");
    let after = idle_connections(&a, &owner, Access::ReadOnly, 2).await;
    assert!(after.contains(&good), "{good} was closed: {after:?}");
}

/// A call dropped on a link that died silently: its connection can never be
/// reset, and gives its place in the pool up instead of keeping it until the
/// kernel notices, a quarter of an hour later.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_silent_link_does_not_keep_its_place_in_the_pool() {
    let link = Link::start().await;
    let a = link.adapter(1).await;
    let marker = format!("silenced-{}", Uuid::new_v4().simple());
    let sleeps = tokio::spawn({
        let a = a.clone();
        let sql = format!("SELECT pg_sleep(8) /* {marker} */");
        async move { a.execute(query(&sql, Access::ReadOnly)).await }
    });
    crate::common::pg_target::await_active_query(&marker).await;
    link.silence();
    sleeps.abort();
    let started = Instant::now();
    let answer = loop {
        match a.execute(query("SELECT 1", Access::ReadOnly)).await {
            Ok(answer) => break answer,
            Err(err) => {
                assert!(matches!(err, ExecError::Unavailable), "{err:?}");
                assert!(started.elapsed() < PATIENCE, "the pool never recovered");
            }
        }
    };
    assert_eq!(answer.rows, vec![vec![json!(1)]]);
}

/// A call dropped mid-statement is cancelled, and its connection, reset, is
/// the one the next call runs on: a disconnect costs nobody a new login.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_dropped_call_leaves_its_connection_usable() {
    let link = Link::start().await;
    let a = link.adapter(1).await;
    let before = pid(a
        .execute(query("SELECT pg_backend_pid()", Access::ReadOnly))
        .await);
    // The marker is this test's own: others sleep too.
    let owner = owner().await;
    let marker = format!("dropped_{}", Uuid::new_v4().simple());
    let sql = format!("SELECT set_config('dbmcp.left', 'x', false), pg_sleep(9) AS {marker}");
    let dropped = tokio::spawn({
        let (a, sql) = (a.clone(), sql.clone());
        async move { a.execute(query(&sql, Access::ReadOnly)).await }
    });
    // Asleep, not only active: it is that during the describe too, when there
    // is nothing to cancel and nothing left behind yet.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let asleep: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
             WHERE wait_event = 'PgSleep' AND position($1 in query) > 0)",
        )
        .bind(&marker)
        .fetch_one(&owner)
        .await
        .expect("activity");
        if asleep {
            break;
        }
        assert!(Instant::now() < deadline, "the call never slept");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    dropped.abort();
    let after = "SELECT pg_backend_pid(), current_setting('dbmcp.left', true)";
    let after = a.execute(query(after, Access::ReadOnly)).await;
    let left = after.as_ref().expect("the next call").rows[0][1].clone();
    assert_eq!(pid(after), before, "the connection was thrown away");
    assert!(left.is_null() || left == json!(""), "left behind: {left}");
}
