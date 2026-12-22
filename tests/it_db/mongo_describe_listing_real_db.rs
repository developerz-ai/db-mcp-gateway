//! Mongo `describe_schema` over many and unusual collections, against
//! `target-mongo`: a time series has indexes, and a listing does not cost
//! one round trip after another.
//!
//! Audit assertion intentionally skipped: these drive the adapter directly,
//! never the tool-dispatch path that writes audit rows.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::Database;
use db_mcp_gateway::exec::adapter::{Caller, for_caller};
use db_mcp_gateway::exec::{
    DbAdapter, ExecResult, MongoAdapter, PoolSizing, SchemaDetail, SchemaQuery,
};
use mongodb::bson::{Document, doc};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};
use uuid::Uuid;

use crate::common::mongo_target::{
    TARGET_HOST, database, server, side_client, target_port, wire_message,
};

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

/// The target behind a link that holds every `listIndexes` until two are under
/// way at once, for five seconds in all: a listing that waits for one before
/// it sends the next never has two. With it, the most there were.
async fn gathering_link() -> (u16, watch::Receiver<usize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let (most, seen) = watch::channel(0);
    let most = Arc::new(most);
    let under_way = Arc::new(AtomicUsize::new(0));
    let until = Instant::now() + Duration::from_secs(5);
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let (most, under_way) = (Arc::clone(&most), Arc::clone(&under_way));
            tokio::spawn(async move {
                let Ok(target) = TcpStream::connect((TARGET_HOST, target_port())).await else {
                    return;
                };
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_target, mut to_target) = target.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_target, &mut to_client).await;
                });
                while let Some(request) = wire_message(&mut from_client).await {
                    if request.windows(11).any(|text| text == b"listIndexes") {
                        let now = under_way.fetch_add(1, Ordering::SeqCst) + 1;
                        most.send_modify(|most| *most = now.max(*most));
                        let mut seen = most.subscribe();
                        let _ = timeout_at(until, seen.wait_for(|most| *most > 1)).await;
                        under_way.fetch_sub(1, Ordering::SeqCst);
                    }
                    if to_target.write_all(&request).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (port, seen)
}

/// A caller's share of the pool reads the indexes of a long listing side by
/// side, and they come in order all the same.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_long_listing_is_not_one_round_trip_after_another() {
    const COLLECTIONS: u32 = 30;
    let created = (0..COLLECTIONS)
        .map(|n| doc! { "create": format!("c{n:02}") })
        .collect();
    let name = scratch(created).await;
    let (port, most) = gathering_link().await;

    let described = describe(&name, port).await;
    let most = *most.borrow();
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
    assert!(most > 1, "one after another: {most} at a time");
}
