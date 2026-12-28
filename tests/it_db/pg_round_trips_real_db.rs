//! What a call costs in round trips to the target, counted on the wire
//! (`bin/dev up`). Against a target 15 ms away every one of them is 15 ms the
//! caller waits, whatever the statement: the counts are exact, so a change
//! that adds one fails here and not in production. `website/docs/deployment/
//! pooler-contract.md` publishes them. The same relay makes the target a
//! distant or a busy one, to see what a call's time limit makes of it.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::exec::{
    Access, DbAdapter, ExecError, ExecQuery, ExecResult, ExplainQuery, GuardedSql, Identifier,
    PgAdapter, PoolSizing, QueryParam, SampleQuery, SchemaDetail, SchemaQuery, TableStatsQuery,
};
use serde_json::json;
use sqlx::postgres::PgListener;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::pg_unnamed_statements_real_db::connect_target;
use crate::common::pg_target::{
    TARGET_HOST, ensure_read_role, owner_url, server, writable_database,
};

const PATIENCE: Duration = Duration::from_secs(20);

/// How long the relay keeps a message before the target gets it.
#[derive(Debug, Clone, Copy, Default)]
struct Delay {
    /// The message that opens a transaction.
    opening: Duration,
    /// Every other.
    other: Duration,
}

impl Delay {
    fn of(self, message: &[u8]) -> Duration {
        // A simple query: its kind, four bytes of length, its text.
        match message.get(5..) {
            Some(sql) if sql.starts_with(b"BEGIN") => self.opening,
            _ => self.other,
        }
    }
}

/// A TCP forwarder to the target that counts round trips: each time the
/// gateway speaks after the target did, on any connection.
struct Relay {
    port: u16,
    trips: Arc<AtomicUsize>,
    delay: Arc<Mutex<Delay>>,
}

impl Relay {
    async fn start() -> Self {
        let listener = TcpListener::bind((TARGET_HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let trips: Arc<AtomicUsize> = Arc::default();
        let delay: Arc<Mutex<Delay>> = Arc::default();
        let (counted, delayed) = (trips.clone(), delay.clone());
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(Self::serve(client, counted.clone(), delayed.clone()));
            }
        });
        Self { port, trips, delay }
    }

    /// From here on, on every connection.
    fn delay(&self, delay: Delay) {
        *self.delay.lock().unwrap() = delay;
    }

    async fn serve(mut client: TcpStream, trips: Arc<AtomicUsize>, delay: Arc<Mutex<Delay>>) {
        let mut server = connect_target(&client).await;
        let (mut asked, mut answered) = (vec![0u8; 65536], vec![0u8; 65536]);
        let mut waiting = false;
        loop {
            tokio::select! {
                read = client.read(&mut asked) => {
                    let Ok(n @ 1..) = read else { return };
                    if !std::mem::replace(&mut waiting, true) {
                        trips.fetch_add(1, Ordering::SeqCst);
                    }
                    let kept = delay.lock().unwrap().of(&asked[..n]);
                    if !kept.is_zero() {
                        tokio::time::sleep(kept).await;
                    }
                    if server.write_all(&asked[..n]).await.is_err() {
                        return;
                    }
                }
                read = server.read(&mut answered) => {
                    let Ok(n @ 1..) = read else { return };
                    waiting = false;
                    if client.write_all(&answered[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    async fn adapter(&self) -> PgAdapter {
        ensure_read_role().await;
        let mut target = server();
        target.port = self.port;
        target.databases = vec![writable_database()];
        PgAdapter::open(
            &target,
            &target.databases[0],
            PoolSizing::default(),
            DetachedTasks::new(),
        )
        .await
        .expect("adapter over the relay")
    }

    /// The count once the last call's connection is back in its pool: what a
    /// release costs, nobody waits for.
    async fn settled(&self) -> usize {
        let mut seen = self.trips.load(Ordering::SeqCst);
        loop {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let now = self.trips.load(Ordering::SeqCst);
            if now == seen {
                return now;
            }
            seen = now;
        }
    }

    /// The round trips `call` waits for on a connection that ran it before:
    /// the only one, for a call made while it is being reset would open
    /// another, which has yet to look the table up.
    async fn cost<F>(&self, call: impl Fn() -> F) -> (Result<ExecResult, ExecError>, usize)
    where
        F: Future<Output = Result<ExecResult, ExecError>>,
    {
        self.settled().await;
        let _ = call().await;
        let before = self.settled().await;
        let answer = call().await;
        (answer, self.trips.load(Ordering::SeqCst) - before)
    }
}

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

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_statement_costs_the_round_trips_it_needs() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let owner = sqlx::PgPool::connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("dbmcp_trips_{}", Uuid::new_v4().simple());
    let setup = format!(
        "CREATE TABLE {table} (id int PRIMARY KEY, email text, price money); \
         INSERT INTO {table} SELECT g, 'e' || g, g FROM generate_series(1, 50) g"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(setup))
        .execute(&owner)
        .await
        .expect("fixture");

    let mut counted = Vec::new();
    for (sql, access, trips) in [
        // Open, describe, parse, run, commit.
        ("SELECT id, email FROM $t WHERE id = 1", Access::ReadOnly, 5),
        // Cut off at the row cap, its statement all but done: not cancelled.
        ("SELECT id, email FROM $t", Access::ReadOnly, 5),
        // A `money` column's scale is asked for.
        ("SELECT price FROM $t WHERE id = 1", Access::ReadOnly, 6),
        // Open, parse, run, commit: a write is not described.
        (
            "UPDATE $t SET email = 'x' WHERE id = 2",
            Access::ReadWrite,
            4,
        ),
        (
            "UPDATE $t SET email = 'x' WHERE id = 2 RETURNING id",
            Access::ReadWrite,
            5,
        ),
    ] {
        let run = sql.replace("$t", &table);
        let (answer, cost) = relay.cost(|| a.execute(query(&run, access))).await;
        counted.push((sql, answer, cost, trips));
    }
    let typo = format!("SELECT emial FROM {table}");
    let deadline = Instant::now() + PATIENCE;
    let (refused, advised) = loop {
        let (answer, cost) = relay
            .cost(|| a.execute(query(&typo, Access::ReadOnly)))
            .await;
        let Err(ExecError::Rejected(refused)) = answer else {
            panic!("{typo}: {answer:?}");
        };
        // A lookup that ran out of its 500 ms is no measure of its cost.
        if !refused.near_misses().is_empty() || Instant::now() >= deadline {
            break (refused, cost);
        }
    };
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
        .execute(&owner)
        .await
        .expect("drop");

    for (sql, answer, cost, trips) in counted {
        answer.unwrap_or_else(|err| panic!("{sql}: {err:?}"));
        assert_eq!(cost, trips, "{sql}");
    }
    assert_eq!(refused.near_misses(), ["email"]);
    // Open, describe; the rollback, the lookup. The two of the release run
    // beside the wording of the answer, so they may be counted with them.
    assert!((4..=6).contains(&advised), "advice cost {advised}");
}

/// The type of an array with nothing in it is asked for in one round trip, and
/// one more opens the transaction again where Postgres refuses the question.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_array_of_nothing_costs_the_question_for_its_type() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let filter = "SELECT relname FROM pg_class WHERE $1::int[] IS NULL OR oid::int = ANY ($1)";
    let twice = "SELECT $1::uuid[], 'x'::text = ANY ($1)";
    for (sql, access, list, trips) in [
        (filter, Access::ReadOnly, json!([1]), 5),
        (filter, Access::ReadOnly, json!([]), 6),
        (filter, Access::ReadOnly, json!([null]), 6),
        (twice, Access::ReadOnly, json!([]), 7),
        // Of the write tier the `money` scale is asked for, and no description.
        (filter, Access::ReadWrite, json!([1]), 5),
        (filter, Access::ReadWrite, json!([]), 6),
        (twice, Access::ReadWrite, json!([]), 7),
    ] {
        let params = [QueryParam::Json(list)];
        let run = || a.execute_with_params(query(sql, access), &params);
        let (answer, cost) = relay.cost(run).await;
        answer.unwrap_or_else(|err| panic!("{sql} {params:?}: {err:?}"));
        assert_eq!(cost, trips, "{sql} {access:?} {params:?}");
    }
    // Asked about both, then about the first alone.
    let both = "SELECT 1 = ANY ($1), $2::uuid[], 'x'::text = ANY ($2)";
    let params = [json!([]), json!([])].map(QueryParam::Json);
    let run = || a.execute_with_params(query(both, Access::ReadOnly), &params);
    let (answer, cost) = relay.cost(run).await;
    answer.expect("both lists");
    assert_eq!(cost, 8, "{both}");
}

/// What the gateway asks of the catalog it need not have described: open,
/// parse, run, commit.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_question_of_the_gateways_own_costs_one_less() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let request_id = Uuid::new_v4;
    let schema = |detail| SchemaQuery {
        schema: Some("pg_catalog"),
        table: Some("pg_class"),
        search: None,
        detail,
        statement_timeout_ms: None,
        row_limit: 10,
        sample_limit: 0,
        request_id: request_id(),
    };
    for detail in [
        SchemaDetail::Columns,
        SchemaDetail::Names,
        SchemaDetail::Full,
    ] {
        let (found, cost) = relay.cost(|| a.describe_schema(schema(detail))).await;
        assert!(!found.expect("catalog").rows.is_empty(), "{detail:?}");
        assert_eq!(cost, 4, "{detail:?}");
    }
    let plan = || {
        a.explain(ExplainQuery {
            sql: GuardedSql::parse("SELECT relname FROM pg_class", Access::ReadOnly)
                .expect("guarded"),
            analyze: false,
            statement_timeout_ms: None,
            request_id: request_id(),
        })
    };
    let (plan, cost) = relay.cost(plan).await;
    assert_eq!(plan.expect("plan").columns, ["QUERY PLAN"]);
    assert_eq!(cost, 4, "explain");

    // An answer without a row is described after all, for its columns.
    let (stats, cost) = relay
        .cost(|| {
            a.table_stats(TableStatsQuery {
                schema: "public",
                table: Some("dbmcp_no_such_table"),
                statement_timeout_ms: None,
                row_limit: 10,
                request_id: request_id(),
            })
        })
        .await;
    let stats = stats.expect("table_stats");
    assert!(stats.rows.is_empty() && stats.columns.contains(&"total_bytes".to_owned()));
    assert_eq!(cost, 5, "table_stats of nothing");
}

/// A read that runs out of its time costs what it did, and what it is told of
/// that is paid for by asking: open, parse, run, and one question of the
/// catalog. Nothing of it is part of a call that ends in time.
#[tokio::test]
#[serial_test::parallel(world)]
async fn what_took_a_slow_read_its_time_is_asked_in_four_round_trips() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let sleeps = || ExecQuery {
        statement_timeout_ms: Some(100),
        ..query(
            "SELECT pg_sleep(5), relname FROM pg_class",
            Access::ReadOnly,
        )
    };
    let (timed_out, cost) = relay.cost(|| a.execute(sleeps())).await;
    assert!(
        matches!(timed_out, Err(ExecError::Timeout)),
        "{timed_out:?}"
    );
    // Open, describe, parse, run. The two of a release may be counted with
    // them, as they may below.
    assert!((4..=6).contains(&cost), "the read cost {cost}");
    let before = relay.settled().await;
    let slow = sleeps();
    // Of too few rows to be told: asked for, and answered by nothing.
    assert_eq!(a.why_slow(&slow, &[]).await, None);
    let asked = relay.trips.load(Ordering::SeqCst) - before;
    assert!((4..=6).contains(&asked), "the plan cost {asked}");
}

/// `sample` asks for one row past its cap and no more, so when these few small
/// rows are cut there its statement has ended. One cut at the byte cap can have
/// more left than is worth the wait, and is then cancelled like any read.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_sample_cut_at_its_row_cap_is_not_cancelled() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let owner = sqlx::PgPool::connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("dbmcp_sampled_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE TABLE {table} AS SELECT g AS id FROM generate_series(1, 50) g"
    )))
    .execute(&owner)
    .await
    .expect("fixture");
    let sample = || {
        a.sample(SampleQuery {
            schema: Identifier::parse("public").expect("name"),
            table: Identifier::parse(&table).expect("name"),
            statement_timeout_ms: None,
            row_limit: 5,
            request_id: Uuid::new_v4(),
        })
    };
    let (sampled, cost) = relay.cost(sample).await;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!("DROP TABLE {table}")))
        .execute(&owner)
        .await
        .expect("drop");
    let sampled = sampled.expect("sample");
    assert!(sampled.truncated && sampled.rows.len() == 5, "{sampled:?}");
    assert_eq!(cost, 5, "sample");
}

/// The opening of the transaction counts against the call's time, like every
/// round trip after it. An opening that takes all of it is `unavailable`:
/// nothing of the caller's was sent, so nothing ran, a write included.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_opening_counts_against_the_calls_time() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let ms = Duration::from_millis;
    // The call has half a second more than its statement.
    let call = async |statement_timeout_ms, delay| {
        relay.delay(Delay::default());
        relay.settled().await;
        relay.delay(delay);
        let select = ExecQuery {
            statement_timeout_ms: Some(statement_timeout_ms),
            ..query("SELECT 1", Access::ReadOnly)
        };
        let started = Instant::now();
        (a.execute(select).await, started.elapsed())
    };

    // A healthy target 200 ms away: five round trips, 1 s of 3.5.
    let distant = Delay {
        opening: ms(200),
        other: ms(200),
    };
    let (distant, _) = call(3_000, distant).await;
    // One that is slow to open: 1.2 s, and 2.4 s for the rest.
    let slow = Delay {
        opening: ms(1_200),
        other: ms(600),
    };
    let (slow, _) = call(3_000, slow).await;
    // A pooler in transaction mode with no server connection to give.
    let queued = Delay {
        opening: ms(10_000),
        other: Duration::ZERO,
    };
    let (queued, waited) = call(1_000, queued).await;

    assert_eq!(distant.expect("a healthy call").rows.len(), 1);
    assert!(matches!(slow, Err(ExecError::Timeout)), "{slow:?}");
    assert!(matches!(queued, Err(ExecError::Unavailable)), "{queued:?}");
    // 1.5 s in the queue on the idle connection, and again on a new one.
    assert!(waited < ms(4_500), "queued for {waited:?}");
}

/// A read cut at its cap leaves nothing behind, whether what was left of it
/// ended in time or had to be cancelled. `NOTIFY` shows it: a read-only
/// transaction takes one, and its end decides whether it is sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cut_read_is_rolled_back_however_it_ends() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let owner = sqlx::PgPool::connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let tell = format!("dbmcp_tell_{}", Uuid::new_v4().simple());
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION {tell}(what text) RETURNS text LANGUAGE plpgsql AS \
         $$ BEGIN PERFORM pg_notify('{tell}', what); RETURN what; END $$"
    )))
    .execute(&owner)
    .await
    .expect("fixture");
    let mut listener = PgListener::connect(&owner_url()).await.expect("listener");
    listener.listen(&tell).await.expect("LISTEN");

    let mut cut = Vec::new();
    for sql in [
        format!("SELECT {tell}('whole')"),
        format!("SELECT {tell}('all but done') FROM generate_series(1, 11)"),
        format!(
            "SELECT CASE g WHEN 1 THEN {tell}('cancelled') END, repeat('x', 1000) \
             FROM generate_series(1, 1000000) g"
        ),
    ] {
        cut.push(a.execute(query(&sql, Access::ReadOnly)).await);
    }
    // Sent after them all, so it arrives after whatever they sent.
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "SELECT {tell}('last'); DROP FUNCTION {tell}"
    )))
    .execute(&owner)
    .await
    .expect("the last word");
    let mut told = Vec::new();
    while told.last().is_none_or(|word| word != "last") {
        let word = tokio::time::timeout(PATIENCE, listener.recv()).await;
        let word = word.expect("the last word").expect("a notification");
        told.push(word.payload().to_owned());
    }

    let cut: Vec<bool> = cut
        .into_iter()
        .map(|answer| answer.expect("a read").truncated)
        .collect();
    assert_eq!(cut, [false, true, true]);
    assert_eq!(told, ["whole", "last"]);
}

/// Between two round trips of a call its backend is idle in transaction, and
/// Postgres ignores a cancel. `cancel_query` waits for the statement, and what
/// it then answers is so.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cancel_between_two_round_trips_stops_the_call() {
    let relay = Relay::start().await;
    let a = relay.adapter().await;
    let replica = Relay::start().await.adapter().await;
    let owner = sqlx::PgPool::connect(&owner_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    relay.settled().await;
    relay.delay(Delay {
        opening: Duration::ZERO,
        other: Duration::from_millis(250),
    });
    let sleeps = query("SELECT pg_sleep(8)", Access::ReadOnly);
    let request_id = sleeps.request_id;
    let cancel = async {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let between: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE state = 'idle in transaction' AND position($1 in application_name) > 0)",
            )
            .bind(request_id.simple().to_string())
            .fetch_one(&owner)
            .await
            .expect("activity");
            if between {
                return replica.cancel_request(request_id).await;
            }
            assert!(Instant::now() < deadline, "never between two round trips");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let (answer, cancelled) = tokio::join!(a.execute(sleeps), cancel);
    assert!(matches!(cancelled, Ok(true)), "{cancelled:?}");
    assert!(matches!(answer, Err(ExecError::Cancelled)), "{answer:?}");
}
