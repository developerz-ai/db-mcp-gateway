//! What a call costs in round trips to the target, counted on the wire
//! (`bin/dev up`). Against a target 15 ms away every one of them is 15 ms the
//! caller waits, whatever the statement: the counts are exact, so a change
//! that adds one fails here and not in production. `website/docs/deployment/
//! pooler-contract.md` publishes them.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::exec::{
    Access, DbAdapter, ExecError, ExecQuery, ExecResult, ExplainQuery, GuardedSql, Identifier,
    PgAdapter, PoolSizing, SampleQuery, SchemaDetail, SchemaQuery, TableStatsQuery,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use super::pg_unnamed_statements_real_db::connect_target;
use crate::common::pg_target::{
    TARGET_HOST, ensure_read_role, owner_url, server, writable_database,
};

const PATIENCE: Duration = Duration::from_secs(20);

/// A TCP forwarder to the target that counts round trips: each time the
/// gateway speaks after the target did, on any connection.
struct Relay {
    port: u16,
    trips: Arc<AtomicUsize>,
}

impl Relay {
    async fn start() -> Self {
        let listener = TcpListener::bind((TARGET_HOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let trips: Arc<AtomicUsize> = Arc::default();
        let counted = trips.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(Self::serve(client, counted.clone()));
            }
        });
        Self { port, trips }
    }

    async fn serve(mut client: TcpStream, trips: Arc<AtomicUsize>) {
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

/// `sample` asks for one row past its cap, so its statement always ends by
/// itself.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_sample_is_never_cancelled() {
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
