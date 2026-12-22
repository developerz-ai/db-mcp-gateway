//! What holds for the answers of all admin routes: a large one is charged to
//! its caller, and none may be kept by a cache.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::state::permissions::{
    LiveGrant, Page, PermissionsDatabase, PermissionsGrant, PermissionsRepo, PermissionsUser,
    RepoError,
};
use reqwest::StatusCode;
use serde_json::json;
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

    let grants = format!("/admin/v1/grants?user_id={user_id}");
    for (path, body) in [
        ("/admin/v1/users?limit=1000", None),
        (&grants, None),
        ("/admin/v1/permissions/export", None),
        ("/admin/v1/permissions/diff", Some(json!({ "grants": [] }))),
    ] {
        let (status, answer) = match body {
            None => h.get(path).await,
            Some(body) => h.post(path, &body).await,
        };
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{path}: {answer}");
        let error = json!({ "category": "rate_limited", "code": "concurrency_limit_exceeded" });
        assert_eq!(answer["error"], error, "{path}");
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
