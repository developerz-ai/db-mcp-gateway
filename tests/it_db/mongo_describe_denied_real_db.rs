//! Mongo `describe_schema` `full` as a role that may list every collection
//! but read only some: the unreadable one is still listed, its sample
//! withheld, and the readable ones keep theirs — one denied `find` never
//! sinks the listing, nor does one that fails. And as the narrower role
//! `target-roles.md` describes, which holds its privileges on one collection
//! only. Against `target-mongo`.
//!
//! Audit assertion intentionally skipped: this drives the adapter directly,
//! never the tool-dispatch path that writes audit rows.

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Password};
use db_mcp_gateway::exec::{
    DbAdapter, ExecError, ExecResult, MongoAdapter, PoolSizing, SchemaDetail, SchemaQuery,
};
use mongodb::bson::{Document, doc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::mongo_target::{database, server, side_client};

const PASSWORD: &str = "deny-dev-only";

/// A throwaway database holding `open` and `closed`, and a user of it.
struct Fixture {
    database: String,
    user: String,
}

impl Fixture {
    /// The role lists both collections but may `find` in `open` only.
    async fn create() -> Self {
        Self::with_privileges(&[
            ("", &["listCollections", "listIndexes"]),
            ("open", &["find"]),
        ])
        .await
    }

    /// The role holds `actions` on each `(collection, actions)`; an empty
    /// name is every collection of the database.
    async fn with_privileges(privileges: &[(&str, &[&str])]) -> Self {
        let id = Uuid::new_v4().simple().to_string();
        let fixture = Self {
            database: format!("deny_{}", &id[..12]),
            user: format!("deny_{}", &id[..12]),
        };
        let db = side_client().database(&fixture.database);
        for collection in ["open", "closed"] {
            db.collection(collection)
                .insert_one(doc! { "field": 1 })
                .await
                .expect("seed");
        }
        let privileges: Vec<Document> = privileges
            .iter()
            .map(|(collection, actions)| {
                doc! {
                    "resource": { "db": &fixture.database, "collection": *collection },
                    "actions": actions.to_vec(),
                }
            })
            .collect();
        db.run_command(doc! { "createRole": "lister", "privileges": privileges, "roles": [] })
            .await
            .expect("createRole");
        db.run_command(doc! {
            "createUser": &fixture.user, "pwd": PASSWORD, "roles": ["lister"],
        })
        .await
        .expect("createUser");
        fixture
    }

    async fn adapter(&self) -> MongoAdapter {
        let database = Database {
            name: self.database.clone(),
            role: self.user.clone(),
            password: Password::Literal(PASSWORD.into()),
            auth_database: Some(self.database.clone()),
            ..database()
        };
        let server = db_mcp_gateway::config::Server {
            databases: vec![database.clone()],
            ..server("mongo")
        };
        MongoAdapter::open(
            &server,
            &database,
            PoolSizing::default(),
            DetachedTasks::new(),
        )
        .await
        .expect("target-mongo reachable")
    }

    async fn drop(self) {
        let db = side_client().database(&self.database);
        for command in [
            doc! { "dropAllUsersFromDatabase": 1 },
            doc! { "dropAllRolesFromDatabase": 1 },
            doc! { "dropDatabase": 1 },
        ] {
            db.run_command(command).await.expect("fixture teardown");
        }
    }
}

async fn describe(fixture: &Fixture, detail: SchemaDetail) -> Result<ExecResult, ExecError> {
    let query = SchemaQuery {
        schema: None,
        table: None,
        search: None,
        detail,
        statement_timeout_ms: None,
        row_limit: 100,
        sample_limit: 5,
        request_id: Uuid::new_v4(),
    };
    fixture.adapter().await.describe_schema(query).await
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_collection_the_role_cannot_read_is_listed_with_its_sample_withheld() {
    let fixture = Fixture::create().await;
    let described = describe(&fixture, SchemaDetail::Full).await;
    fixture.drop().await;

    let described = described.expect("the listing answers");
    let sample = |name: &str| -> Value {
        described
            .rows
            .iter()
            .find(|row| row[1] == name)
            .map(|row| row[4].clone())
            .unwrap_or_else(|| panic!("{name} not listed: {:?}", described.rows))
    };
    assert_eq!(sample("open")["sampled"], 1, "{:?}", described.rows);
    assert_eq!(
        sample("closed"),
        json!({ "sampled": 0, "fields": [], "truncated": false,
                "withheld": "not readable by the database role" })
    );
}

/// The role may read all of it, but one view's pipeline fails on what it reads.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_view_that_fails_when_read_is_listed_with_the_reason() {
    let everything: &[&str] = &["find", "listCollections", "listIndexes"];
    let fixture = Fixture::with_privileges(&[("", everything)]).await;
    let number = doc! { "$toInt": { "$concat": ["n", { "$toString": "$field" }] } };
    let view = doc! {
        "create": "broken", "viewOn": "open", "pipeline": [{ "$project": { "number": number } }],
    };
    let db = side_client().database(&fixture.database);
    let created = db.run_command(view).await;
    let described = describe(&fixture, SchemaDetail::Full).await;
    fixture.drop().await;

    created.expect("the view is made");
    let rows = described.expect("the listing answers").rows;
    let row = |name: &str| rows.iter().find(|row| row[1] == name).expect("listed");
    assert_eq!(
        row("broken")[2..],
        [
            json!("view"),
            json!([]),
            json!({ "sampled": 0, "fields": [], "truncated": false,
                    "withheld": "value conversion failed (code 241)" })
        ]
    );
    for readable in ["open", "closed"] {
        assert_eq!(row(readable)[4]["sampled"], 1, "{rows:?}");
    }
}

/// A role with its actions on `open` alone cannot run a full
/// `listCollections`; it still gets a listing, of the one it may read.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_role_narrowed_to_one_collection_describes_that_one() {
    let fixture =
        Fixture::with_privileges(&[("open", &["find", "listCollections", "listIndexes"])]).await;
    let described = describe(&fixture, SchemaDetail::Full).await;
    let name = fixture.database.clone();
    fixture.drop().await;

    let rows = described.expect("the listing answers").rows;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0][..3],
        [json!(name), json!("open"), json!("collection")]
    );
    assert_eq!(rows[0][3][0]["name"], "_id_");
    assert_eq!(rows[0][4]["sampled"], 1);
}

/// Without `listIndexes` the indexes are unknown, not none.
#[tokio::test]
#[serial_test::parallel(world)]
async fn indexes_the_role_cannot_list_are_withheld_not_shown_empty() {
    let fixture = Fixture::with_privileges(&[("open", &["find"])]).await;
    let described = describe(&fixture, SchemaDetail::Columns).await;
    fixture.drop().await;

    let rows = described.expect("the listing answers").rows;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0][3],
        json!([{ "withheld": "not readable by the database role" }])
    );
}
