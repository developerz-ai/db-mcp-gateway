//! Mongo `describe_schema` over many and unusual collections, against
//! `target-mongo`: a time series has indexes, and a listing does not cost
//! one round trip after another.
//!
//! Audit assertion intentionally skipped: these drive the adapter directly,
//! never the tool-dispatch path that writes audit rows.

use std::time::{Duration, Instant};

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::Database;
use db_mcp_gateway::exec::adapter::{Caller, for_caller};
use db_mcp_gateway::exec::{
    DbAdapter, ExecResult, MongoAdapter, PoolSizing, SchemaDetail, SchemaQuery,
};
use mongodb::bson::{Document, doc};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::common::mongo_target::{TARGET_HOST, database, server, side_client, target_port};

/// A throwaway database holding what `commands` create.
async fn scratch(commands: Vec<Document>) -> String {
    let id = Uuid::new_v4().simple().to_string();
    let name = format!("listing_{}", &id[..12]);
    for command in commands {
        side_client()
            .database(&name)
            .run_command(command)
            .await
            .expect("create");
    }
    name
}

async fn describe(name: &str, port: u16) -> ExecResult {
    let database = Database {
        name: name.to_owned(),
        ..database()
    };
    let mut target = server("mongo-listing");
    target.host = "127.0.0.1".to_owned();
    target.port = port;
    let adapter = MongoAdapter::open(
        &target,
        &database,
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("client builds");
    let query = SchemaQuery {
        schema: None,
        table: None,
        search: None,
        detail: SchemaDetail::Columns,
        statement_timeout_ms: None,
        row_limit: 100,
        sample_limit: 0,
        request_id: Uuid::new_v4(),
    };
    for_caller(Caller::new("lister"), adapter.describe_schema(query))
        .await
        .expect("describes")
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_time_series_has_indexes_and_a_view_has_none() {
    let name = scratch(vec![
        doc! { "create": "readings", "timeseries": { "timeField": "at", "metaField": "sensor" } },
        doc! { "create": "recent", "viewOn": "readings", "pipeline": [] },
    ])
    .await;
    let described = describe(&name, target_port()).await;
    let _ = side_client()
        .database(&name)
        .run_command(doc! { "dropDatabase": 1 })
        .await;

    let row = |collection: &str| {
        described
            .rows
            .iter()
            .find(|row| row[1] == collection)
            .unwrap_or_else(|| panic!("{collection} not listed: {:?}", described.rows))
    };
    assert_eq!(row("readings")[2], "timeseries");
    assert_eq!(
        row("readings")[3][0]["key"],
        json!({ "sensor": 1, "at": 1 }),
        "{:?}",
        row("readings")
    );
    assert_eq!(row("recent")[3], json!([]));
}

/// The target behind a link that takes `delay` to carry each request.
async fn slow_link(delay: Duration) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Ok(target) = TcpStream::connect((TARGET_HOST, target_port())).await else {
                    return;
                };
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_target, mut to_target) = target.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_target, &mut to_client).await;
                });
                let mut request = vec![0; 64 * 1024];
                while let Ok(n @ 1..) = from_client.read(&mut request).await {
                    tokio::time::sleep(delay).await;
                    if to_target.write_all(&request[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Thirty collections over a 50 ms link are a second and a half of round
/// trips one after another; a caller's share of the pool reads them side by
/// side, in the same order.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_long_listing_is_not_one_round_trip_after_another() {
    const COLLECTIONS: u32 = 30;
    const DELAY: Duration = Duration::from_millis(50);
    let created = (0..COLLECTIONS)
        .map(|n| doc! { "create": format!("c{n:02}") })
        .collect();
    let name = scratch(created).await;
    let port = slow_link(DELAY).await;

    let started = Instant::now();
    let described = describe(&name, port).await;
    let elapsed = started.elapsed();
    let _ = side_client()
        .database(&name)
        .run_command(doc! { "dropDatabase": 1 })
        .await;

    let names: Vec<&str> = described
        .rows
        .iter()
        .filter_map(|row| row[1].as_str())
        .collect();
    let expected: Vec<String> = (0..COLLECTIONS).map(|n| format!("c{n:02}")).collect();
    assert_eq!(names, expected);
    assert!(
        elapsed < DELAY * COLLECTIONS,
        "one after another: {elapsed:?} for {COLLECTIONS} collections"
    );
}
