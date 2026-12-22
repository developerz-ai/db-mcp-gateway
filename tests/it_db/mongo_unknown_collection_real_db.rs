//! A read of a collection that does not exist, against `target-mongo`: Mongo
//! answers it empty, the gateway refuses it with the names close to it — and
//! only with names the role may see.
//!
//! Audit assertion intentionally skipped: these drive the adapter directly,
//! never the tool-dispatch path that writes audit rows.

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password, Server};
use db_mcp_gateway::exec::answer_memory::AnswerBudget;
use db_mcp_gateway::exec::{
    Access, DbAdapter, DbRejection, ExecError, ExecQuery, ExecResult, Identifier, MongoAdapter,
    PoolSizing, SampleQuery,
};
use mongodb::bson::doc;
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::common::mongo_target::{
    TARGET_HOST, database, server, side_client, target_port, wire_message,
};

const PASSWORD: &str = "unknown-dev-only";

/// A throwaway database, so the names in it are the test's own.
struct Scratch {
    name: String,
}

impl Scratch {
    async fn create() -> Self {
        let id = Uuid::new_v4().simple().to_string();
        let scratch = Self {
            name: format!("unknown_{}", &id[..12]),
        };
        let db = side_client().database(&scratch.name);
        for (collection, documents) in [("users", 2), ("user_events", 1), ("orders", 1)] {
            for n in 0..documents {
                db.collection(collection)
                    .insert_one(doc! { "n": n })
                    .await
                    .expect("seed");
            }
        }
        for command in [
            doc! { "create": "empty" },
            doc! { "create": "nobody", "viewOn": "users", "pipeline": [{ "$match": { "n": -1 } }] },
        ] {
            db.run_command(command).await.expect("create");
        }
        scratch
    }

    async fn adapter(&self) -> MongoAdapter {
        self.adapter_as(Database {
            name: self.name.clone(),
            ..database()
        })
        .await
    }

    /// An adapter whose role may `find` in `orders` and nothing else — not
    /// even `listCollections`.
    async fn narrow_adapter(&self) -> MongoAdapter {
        let db = side_client().database(&self.name);
        db.run_command(doc! {
            "createRole": "orders_only",
            "privileges": [{ "resource": { "db": &self.name, "collection": "orders" }, "actions": ["find"] }],
            "roles": [],
        })
        .await
        .expect("createRole");
        db.run_command(doc! { "createUser": "narrow", "pwd": PASSWORD, "roles": ["orders_only"] })
            .await
            .expect("createUser");
        self.adapter_as(Database {
            name: self.name.clone(),
            role: "narrow".into(),
            password: Password::Literal(PASSWORD.into()),
            auth_database: None,
            ..database()
        })
        .await
    }

    async fn adapter_as(&self, database: Database) -> MongoAdapter {
        open(&server("mongo"), &database).await
    }

    /// An adapter whose listing of every collection is never answered.
    async fn adapter_without_a_listing(&self) -> MongoAdapter {
        let via_proxy = Server {
            host: "127.0.0.1".to_owned(),
            port: proxy_that_swallows_the_listing().await,
            ..server("mongo")
        };
        let database = Database {
            name: self.name.clone(),
            ..database()
        };
        open(&via_proxy, &database).await
    }

    async fn drop(self) {
        let db = side_client().database(&self.name);
        for command in [
            doc! { "dropAllUsersFromDatabase": 1 },
            doc! { "dropAllRolesFromDatabase": 1 },
            doc! { "dropDatabase": 1 },
        ] {
            db.run_command(command).await.expect("teardown");
        }
    }
}

async fn open(server: &Server, database: &Database) -> MongoAdapter {
    MongoAdapter::open(
        server,
        database,
        PoolSizing::default(),
        DetachedTasks::new(),
    )
    .await
    .expect("target-mongo reachable; run `bin/dev up`")
}

/// The target behind a proxy that passes on everything but a listing of all
/// collections, as a server does whose catalog is slow to read. A lookup by
/// name goes through: its filter names a collection.
async fn proxy_that_swallows_the_listing() -> u16 {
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
                while let Some(request) = wire_message(&mut from_client).await {
                    let holds = |text: &[u8]| request.windows(text.len()).any(|at| at == text);
                    if holds(b"listCollections") && !holds(b"usres") && !holds(b"empty") {
                        continue;
                    }
                    if to_target.write_all(&request).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

async fn run(a: &MongoAdapter, sql: &str) -> Result<ExecResult, ExecError> {
    a.execute(ExecQuery {
        sql,
        binds: &[],
        statement_timeout_ms: None,
        row_limit: 10,
        access: Access::ReadOnly,
        dry_run: false,
        request_id: Uuid::new_v4(),
    })
    .await
}

fn refusal(result: Result<ExecResult, ExecError>, what: &str) -> DbRejection {
    match result {
        Err(ExecError::Rejected(rejection)) => rejection,
        other => panic!("{what}: expected a refusal, got {other:?}"),
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn every_read_of_a_misspelled_collection_names_the_right_one() {
    let scratch = Scratch::create().await;
    let a = scratch.adapter().await;
    let mut results = Vec::new();
    for sql in [
        r#"{"find":"usres","filter":{}}"#,
        r#"{"count":"usres"}"#,
        r#"{"distinct":"usres","key":"n"}"#,
        r#"{"aggregate":"usres","pipeline":[{"$match":{}}],"cursor":{}}"#,
        r#"{"listIndexes":"usres"}"#,
    ] {
        results.push((sql, run(&a, sql).await));
    }
    let sampled = a
        .sample(SampleQuery {
            schema: Identifier::parse("public").expect("identifier"),
            table: Identifier::parse("usres").expect("identifier"),
            statement_timeout_ms: None,
            row_limit: 5,
            request_id: Uuid::new_v4(),
        })
        .await;
    results.push(("sample", sampled));
    scratch.drop().await;

    for (sql, result) in results {
        let rejection = refusal(result, sql);
        assert_eq!(rejection.sqlstate(), "26", "{sql}");
        assert!(
            rejection.message().contains("`usres`"),
            "{sql}: {rejection}"
        );
        assert_eq!(rejection.near_misses(), ["users"], "{sql}");
    }
}

/// The names close to it are a help, not the finding: without them a read of a
/// collection known to be missing is still an error.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_missing_collection_is_refused_without_its_near_misses_too() {
    let scratch = Scratch::create().await;
    let a = scratch.adapter_without_a_listing().await;
    let missing = run(&a, r#"{"find":"usres"}"#).await;
    let present = run(&a, r#"{"find":"empty"}"#).await;
    scratch.drop().await;

    let rejection = refusal(missing, "usres");
    assert_eq!(rejection.sqlstate(), "26");
    assert!(rejection.near_misses().is_empty(), "{rejection:?}");
    assert!(present.expect("it exists").rows.is_empty());
}

/// A lookup whose one row had no room in the call's answer memory found
/// something: it is no proof that the collection is missing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_lookup_that_was_cut_does_not_prove_a_collection_missing() {
    /// What a call may hold before it is counted.
    const FREE_BYTES: usize = 64 * 1024;
    let scratch = Scratch::create().await;
    let a = scratch.adapter().await;
    let nothing_left = AnswerBudget::new(0);
    let memory = nothing_left.call(&nothing_left.share());
    memory.hold(FREE_BYTES).expect("free of charge");
    let empty = memory.clone().scope(run(&a, r#"{"find":"empty"}"#)).await;
    scratch.drop().await;

    assert!(memory.refused().is_some(), "the lookup had room after all");
    let empty = empty.unwrap_or_else(|err| panic!("it exists: {err:?}"));
    assert!(empty.rows.is_empty(), "{empty:?}");
}

/// Empty is an answer when the collection is there: an empty one, a filter
/// nothing matches, a view over nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_answer_from_a_collection_that_exists_stays_one() {
    let scratch = Scratch::create().await;
    let a = scratch.adapter().await;
    let mut results = Vec::new();
    for (sql, rows) in [
        (r#"{"find":"empty"}"#, json!([])),
        (r#"{"count":"empty"}"#, json!([[0]])),
        (r#"{"find":"users","filter":{"n":99}}"#, json!([])),
        (r#"{"find":"nobody"}"#, json!([])),
        (
            r#"{"aggregate":1,"pipeline":[{"$documents":[]}],"cursor":{}}"#,
            json!([]),
        ),
        (
            r#"{"aggregate":{"$numberInt":"1"},"pipeline":[{"$documents":[]}],"cursor":{}}"#,
            json!([]),
        ),
        (
            r#"{"aggregate":{"$numberDouble":"1.0"},"pipeline":[{"$documents":[]}],"cursor":{}}"#,
            json!([]),
        ),
    ] {
        results.push((sql, rows, run(&a, sql).await));
    }
    scratch.drop().await;

    for (sql, rows, result) in results {
        let result = result.unwrap_or_else(|err| panic!("{sql}: {err:?}"));
        assert_eq!(json!(result.rows), rows, "{sql}");
    }
}

/// A role limited to one collection learns that one's name and no other:
/// `users` exists, is one letter away, and is not offered.
#[tokio::test]
#[serial_test::parallel(world)]
async fn only_names_the_role_may_see_are_offered() {
    let scratch = Scratch::create().await;
    let a = scratch.narrow_adapter().await;
    let typo = run(&a, r#"{"find":"order"}"#).await;
    let hidden = run(&a, r#"{"find":"user"}"#).await;
    let known = run(&a, r#"{"count":"orders"}"#).await;
    scratch.drop().await;

    let typo = refusal(typo, "order");
    assert_eq!(typo.to_string(), "13 not authorized");
    assert_eq!(typo.near_misses(), ["orders"]);
    let hidden = refusal(hidden, "user");
    assert_eq!(hidden.sqlstate(), "13");
    assert!(hidden.near_misses().is_empty(), "{hidden:?}");
    assert_eq!(known.expect("its own collection").rows, [[json!(1)]]);
}
