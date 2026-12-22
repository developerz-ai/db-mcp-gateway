//! What holds for the answers of all admin routes: a large one is charged to
//! its caller, and none may be kept by a cache.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::exec::answer_memory::{AnswerBudget, Full};
use db_mcp_gateway::state::permissions::pg::export::all_live_grants;
use db_mcp_gateway::state::permissions::{
    DbType, LiveGrant, Page, PermissionsDatabase, PermissionsGrant, PermissionsRepo,
    PermissionsSeed, PermissionsUser, RepoError,
};
use reqwest::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use crate::admin_o10_support::{ADMIN_GROUP, O10, YAML, unique};
use crate::common::env::state_pool;
use crate::common::gateway::GatewayBuilder;

/// More than every answer has for free, 64 KiB.
const LARGE: usize = 100_000;

/// With no memory for answers at all, lists and documents that are not small
/// are refused, and told and audited as never read. What a write did is told.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_large_answer_is_charged_and_refused_before_it_is_audited() {
    let blocks: String = (0..500)
        .map(|n| {
            format!(
                "  - group: o10-{n}\n    grants:\n      \
                 - {{ server: prod, database: app, action: query_read }}\n"
            )
        })
        .collect();
    let builder = GatewayBuilder::new(&format!("{YAML}{blocks}")).answer_memory(0);
    let mut h = O10::spawn_builder(state_pool().await, builder).await;
    let (user_id, _) = h.user("o10-large", &["g".repeat(LARGE).as_str()]).await;
    let long = json!({ "note": "x".repeat(LARGE) });
    h.wildcard_grant(user_id, long).await;

    let offset = offset_of_the_newest_user(&h.pool).await;
    let users = format!("/admin/v1/users?limit=1000&offset={offset}");
    let grants = format!("/admin/v1/grants?user_id={user_id}");
    // The document of before: next to nothing to say about it.
    let desired: Vec<_> = (0..500)
        .map(|n| {
            json!({ "subject": { "group": format!("o10-{n}") }, "server": "prod",
                    "database": "app", "action": "query_read" })
        })
        .collect();
    for (path, body) in [
        (users.as_str(), None),
        (&grants, None),
        ("/admin/v1/permissions/export", None),
        (
            "/admin/v1/permissions/diff",
            Some(json!({ "grants": desired })),
        ),
    ] {
        let (status, answer) = match body {
            None => h.get(path).await,
            Some(body) => h.post(path, &body).await,
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {answer}");
        let error = &answer["error"];
        assert_eq!(error["category"], "rate_limited", "{path}: {answer}");
        assert_eq!(error["code"], "concurrency_limit_exceeded", "{path}");
        assert!(error["message"].is_string(), "{path}: {answer}");
        assert!(answer["request_id"].is_string(), "{path}: {answer}");
    }
    assert_eq!(h.admin_reads("admin.permissions_export").await, 0);
    assert_eq!(h.admin_reads("admin.permissions_diff").await, 0);

    let written = h
        .http()
        .patch(format!("{}/admin/v1/users/{user_id}", h.url))
        .bearer_auth(&h.admin)
        .json(&json!({ "user_email": "new@example.com" }))
        .send()
        .await
        .expect("patch");
    assert_eq!(written.status(), StatusCode::OK);
    assert!(written.text().await.expect("the row").len() > LARGE);
    h.cleanup().await;
}

/// Text there is no room for once all it is made of has found some: \u0001 is
/// six times as long in JSON as in memory. Nothing was told of the comparison
/// that was made, so no row says that it was. In plain letters the same document
/// is answered.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_answer_refused_while_it_is_written_is_not_audited() {
    let builder = GatewayBuilder::new(YAML).answer_memory(28 * 1024 * 1024);
    let h = O10::spawn_builder(state_pool().await, builder).await;
    for (letter, expected, audited) in [
        ("\u{1}", StatusCode::TOO_MANY_REQUESTS, 0),
        ("x", StatusCode::OK, 1),
    ] {
        let subject = json!({ "group": letter.repeat(5 * 1024 * 1024 / 2) });
        let grant = json!({ "subject": subject, "server": "prod", "database": "app",
                            "action": "query_read" });
        let desired = json!({ "grants": [grant] });
        let (status, _) = h.post("/admin/v1/permissions/diff", &desired).await;
        assert_eq!(status, expected, "{letter:?}");
        let rows = h.admin_reads("admin.permissions_diff").await;
        assert_eq!(rows, audited, "{letter:?}");
    }
    h.cleanup().await;
}

/// Where a page of 1000 begins that has the newest user in it, however many
/// others have left in the store, or take out of it meanwhile.
async fn offset_of_the_newest_user(pool: &PgPool) -> u32 {
    let sql = "SELECT count(*) FROM permissions_users WHERE deleted_at IS NULL";
    let users: i64 = sqlx::query_scalar(sql).fetch_one(pool).await.expect(sql);
    u32::try_from(users).expect("a count").saturating_sub(500)
}

/// They are charged as they arrive: a store there is no memory for is not read
/// to its end, and then found to be too large.
#[tokio::test]
#[serial_test::parallel(world)]
async fn rows_there_is_no_memory_for_are_refused_by_the_store() {
    let mut h = O10::spawn().await;
    let (user_id, _) = h.user("o10-rows", &["g".repeat(LARGE).as_str()]).await;
    let long = json!({ "note": "x".repeat(LARGE) });
    h.wildcard_grant(user_id, long).await;
    let server = unique("o10-rows").repeat(LARGE / 32);
    let database = h.repo.create_database(&server, "app", DbType::Postgres);
    let database = database.await.expect("seed database").id;
    let sql = "SELECT count(*) FROM permissions_databases WHERE deleted_at IS NULL AND server < $1";
    let first: i64 = sqlx::query_scalar(sql)
        .bind(&server)
        .fetch_one(&h.pool)
        .await
        .expect(sql);
    let first = u32::try_from(first).expect("a count");

    let budget = AnswerBudget::new(0);
    let call = || budget.uncapped(&budget.share());
    let page = |offset| Page::new(Some(1000), Some(offset));
    let users = page(offset_of_the_newest_user(&h.pool).await);
    let users = call().scope(h.repo.list_users(users)).await;
    let databases = page(first.saturating_sub(500));
    let databases = call().scope(h.repo.list_databases(databases)).await;
    let grants = h.repo.list_grants(Some(user_id), None, page(0));
    let grants = call().scope(grants).await;
    let all = call().scope(all_live_grants(&h.pool)).await;
    h.cleanup().await;
    sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
        .bind(database)
        .execute(&h.pool)
        .await
        .expect("remove the row");
    for read in [
        users.map(|rows| rows.len()),
        databases.map(|rows| rows.len()),
        grants.map(|rows| rows.len()),
        all.map(|rows| rows.len()),
    ] {
        assert!(
            matches!(read, Err(RepoError::NoMemory(Full::Caller))),
            "{read:?}"
        );
    }
}

/// A store with a defect, for the one answer that no handler makes.
#[derive(Debug)]
struct Panics;

#[async_trait]
impl PermissionsRepo for Panics {
    async fn get_user(&self, _: Uuid) -> Result<Option<PermissionsUser>, RepoError> {
        panic!("a defect")
    }
    async fn list_users(&self, _: Page) -> Result<Vec<PermissionsUser>, RepoError> {
        panic!("a defect")
    }
    async fn get_database(&self, _: Uuid) -> Result<Option<PermissionsDatabase>, RepoError> {
        panic!("a defect")
    }
    async fn list_databases(&self, _: Page) -> Result<Vec<PermissionsDatabase>, RepoError> {
        panic!("a defect")
    }
    async fn get_grant(&self, _: Uuid) -> Result<Option<PermissionsGrant>, RepoError> {
        panic!("a defect")
    }
    async fn list_grants(
        &self,
        _: Option<Uuid>,
        _: Option<Uuid>,
        _: Page,
    ) -> Result<Vec<PermissionsGrant>, RepoError> {
        panic!("a defect")
    }
    async fn live_grants_for_sub(&self, _: &str) -> Result<Vec<LiveGrant>, RepoError> {
        panic!("a defect")
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_answer_to_a_panic_is_not_to_be_stored_either() {
    let gw = GatewayBuilder::new(YAML)
        .admin(ADMIN_GROUP, true)
        .repo(Arc::new(Panics))
        .spawn(state_pool().await)
        .await;
    let (sub, groups) = (unique("o10-panic"), [ADMIN_GROUP.to_owned()]);
    let ttl = Duration::from_secs(600);
    let session = gw
        .sessions
        .create(&sub, "o10@example.com", &groups, ttl, None);
    let session = session.await.expect("a session").id;
    let bearer = jwt::issue(&gw.auth_config.session_signing_key, session, &sub, ttl);

    let response = reqwest::Client::new()
        .get(format!("{}/admin/v1/users", gw.url))
        .bearer_auth(bearer.expect("a token"))
        .send()
        .await
        .expect("an answer, not a reset");
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(response.headers()["cache-control"], "no-store");
}
