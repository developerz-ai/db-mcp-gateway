//! Integration tests for `/admin/v1/users` (#52).
//!
//! Boots the gateway against the dev state DB (`bin/dev up`). Each test mints
//! its own session JWT directly (skipping the OIDC flow that `auth_e2e.rs`
//! exercises) so we can vary the caller's groups per test without spinning up
//! a mock IdP each time.
//!
//! Acceptance from #52:
//!  - admin allowed across CRUD
//!  - non-admin → 403, no data write, no audit row
//!  - every write produces an audit row
//!
//! Also covers the rollback path deferred from #51: an audit-write failure
//! must roll back the data write end-to-end.
//!
//! Tests use unique `user_sub` values and clean up after themselves so they
//! coexist with each other and with dev rows.

use crate::common;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use crate::common::cleanup::{delete_permissions_audit, delete_permissions_user};
use crate::common::env::state_pool;
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder};
use axum::Router;
use axum::extract::Request;
use axum::middleware as axum_mw;
use axum::middleware::Next;
use db_mcp_gateway::auth::{AuthConfig, Identity, SessionId, SessionStore, jwt};
use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::state::permissions::{
    DbType, GrantAction, GrantTarget, PermissionsRepo, PermissionsSeed, pg::PgPermissionsRepo,
};
use db_mcp_gateway::transport::admin;
use db_mcp_gateway::transport::admin::middleware::AdminActor;
use db_mcp_gateway::transport::admin::users::UsersState;
use reqwest::StatusCode;
use secrecy::SecretSlice;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row;
use uuid::Uuid;

/// Databases may only be registered when the config declares them, so declare
/// every server these tests register on; [`admin_yaml`] adds the databases.
const ADMIN_YAML: &str = "servers:
  - name: prod
    kind: postgres
    description: admin e2e
    host: prod.example.invalid
    databases:
      - { name: app, role: ro, password: hunter2 }
  - name: cap
    kind: postgres
    description: admin e2e
    host: cap.example.invalid
    databases:
      - { name: app, role: ro, password: hunter2 }
permissions: []
";

const ADMIN_GROUP: &str = "db-mcp-gateway-admins";

/// Unique per process, so database names never collide with a concurrent run
/// on the live `(server, db_name)` index.
static RUN: LazyLock<String> = LazyLock::new(|| Uuid::new_v4().simple().to_string());

/// Databases the concurrency-cap test registers on `cap`: the cap plus the
/// first and the shed request, with headroom.
const CAP_DBS: usize = 24;

fn flush_db(stage: &str) -> String {
    format!("flush-{stage}-{}", *RUN)
}

fn cap_db(n: usize) -> String {
    format!("cap-{}-{n}", *RUN)
}

/// [`ADMIN_YAML`] declaring every database these tests register.
fn admin_yaml() -> String {
    let declare =
        |name: String| format!("      - {{ name: {name}, role: ro, password: hunter2 }}\n");
    let prod: String = ["app", "renamed"]
        .map(flush_db)
        .into_iter()
        .map(declare)
        .collect();
    let cap: String = (0..CAP_DBS).map(cap_db).map(declare).collect();
    let host = |server: &str| format!("    host: {server}.example.invalid\n    databases:\n");
    ADMIN_YAML
        .replace(&host("prod"), &format!("{}{prod}", host("prod")))
        .replace(&host("cap"), &format!("{}{cap}", host("cap")))
}

/// Insert a session row, mint a JWT for it, and return both.
async fn mint_session(
    sessions: &SessionStore,
    signing_key: &SecretSlice<u8>,
    user_sub: &str,
    user_email: &str,
    groups: &[String],
) -> String {
    let session = sessions
        .create(user_sub, user_email, groups, Duration::from_secs(600), None)
        .await
        .expect("create session");
    jwt::issue(signing_key, session.id, user_sub, Duration::from_secs(600)).expect("issue JWT")
}

struct Harness {
    base_url: String,
    pool: PgPool,
    cleanup_subs: Vec<String>,
}

impl Harness {
    fn track(&mut self, sub: impl Into<String>) {
        self.cleanup_subs.push(sub.into());
    }

    /// Deletes only tracked subs. A pattern delete (`LIKE 'admin-e2e-%'`)
    /// removed rows concurrently running tests still used, and queued behind
    /// their row locks — stalling those tests' own admin writes past the
    /// client timeout.
    async fn cleanup(&self) {
        for sub in &self.cleanup_subs {
            // Both the permissions row AND any audit rows referencing it.
            let id: Option<Uuid> =
                sqlx::query("SELECT id FROM permissions_users WHERE user_sub = $1 LIMIT 1")
                    .bind(sub)
                    .fetch_optional(&self.pool)
                    .await
                    .ok()
                    .flatten()
                    .and_then(|r| r.try_get::<Uuid, _>("id").ok());
            if let Some(uid) = id {
                delete_permissions_audit(&self.pool, uid).await;
            }
            delete_permissions_user(&self.pool, sub).await;
        }
    }
}

/// `cache = Some(_)` wires the resolver cache into `AppState`; `None`
/// mirrors a YAML-only install and keeps the cache-free tests honest.
async fn spawn_gateway_inner(
    cache: Option<PermissionsCache>,
) -> (Harness, AuthConfig, SessionStore) {
    let pool = state_pool().await;
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(pool.clone()));
    let mut builder = GatewayBuilder::new(&admin_yaml())
        .admin(ADMIN_GROUP, true)
        .repo(repo);
    if let Some(cache) = cache {
        builder = builder.cache(cache);
    }
    let gw = builder.spawn(pool).await;
    (
        Harness {
            base_url: gw.url,
            pool: gw.state_db,
            cleanup_subs: Vec::new(),
        },
        gw.auth_config,
        gw.sessions,
    )
}

async fn spawn_gateway() -> (Harness, AuthConfig, SessionStore) {
    spawn_gateway_inner(None).await
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

async fn latest_audit_for_target(
    pool: &PgPool,
    target_id: Uuid,
) -> Option<(String, Option<Value>, Option<Value>, String, String)> {
    let row = sqlx::query(
        "SELECT action, before, after, request_id, actor_email \
         FROM permissions_audit \
         WHERE target_id = $1 \
         ORDER BY ts DESC, id DESC LIMIT 1",
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .expect("audit query");
    row.map(|r| {
        (
            r.try_get::<String, _>("action").unwrap(),
            r.try_get::<Option<Value>, _>("before").unwrap(),
            r.try_get::<Option<Value>, _>("after").unwrap(),
            r.try_get::<String, _>("request_id").unwrap(),
            r.try_get::<String, _>("actor_email").unwrap(),
        )
    })
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_can_create_user_then_audit_row_recorded() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "target@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    let target_id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    assert_eq!(body["user_sub"], target_sub);
    assert_eq!(body["user_email"], "target@example.com");

    let audit = latest_audit_for_target(&h.pool, target_id)
        .await
        .expect("audit");
    assert_eq!(audit.0, "create");
    assert!(audit.1.is_none(), "create row before must be null");
    assert!(audit.2.is_some(), "create row after must carry payload");
    assert_eq!(audit.4, "admin@example.com");
    assert!(!audit.3.is_empty(), "request_id non-empty");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_repeat_create_logs_as_update() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    let body = json!({
        "user_sub": target_sub,
        "user_email": "v1@example.com",
        "groups": ["engineers"],
    });
    let _ = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let body2 = json!({
        "user_sub": target_sub,
        "user_email": "v2@example.com",
        "groups": ["engineers", "oncall"],
    });
    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&body2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    let target_id: Uuid = v["id"].as_str().unwrap().parse().unwrap();

    let audit = latest_audit_for_target(&h.pool, target_id)
        .await
        .expect("audit");
    assert_eq!(audit.0, "update");
    assert!(audit.1.is_some(), "update row must carry before");
    assert!(audit.2.is_some(), "update row must carry after");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn non_admin_gets_403_and_no_writes() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let nonadmin_sub = format!("nonadmin-e2e-{}", Uuid::new_v4().simple());
    let target_sub = format!("target-e2e-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());
    h.track(nonadmin_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &nonadmin_sub,
        "rando@example.com",
        &["engineers".to_string()],
    )
    .await;

    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "target@example.com",
            "groups": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "forbidden");

    // No data row.
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_users WHERE user_sub = $1)")
            .bind(&target_sub)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
    assert!(!exists, "non-admin call must not insert a user row");

    // No audit row anywhere referencing target_sub (target hasn't been
    // upserted, so we can't look up by id — assert by recent ts + actor_email).
    let recent_count: i64 = sqlx::query(
        "SELECT COUNT(*) FROM permissions_audit WHERE actor_email = 'rando@example.com'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert_eq!(
        recent_count, 0,
        "non-admin 403 must not write any audit row"
    );

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn anonymous_gets_401() {
    let (h, _auth_cfg, _sessions) = spawn_gateway().await;
    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .json(&json!({
            "user_sub": "anon",
            "user_email": "anon@example.com",
            "groups": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_patches_user_audit_carries_before_and_after() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let create: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "old@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_id: Uuid = create["id"].as_str().unwrap().parse().unwrap();

    let resp = client()
        .patch(format!("{}/admin/v1/users/{}", h.base_url, target_id))
        .bearer_auth(&jwt)
        .json(&json!({ "user_email": "new@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["user_email"], "new@example.com");
    assert_eq!(
        v["groups"],
        json!(["engineers"]),
        "PATCH without groups leaves groups unchanged"
    );

    let audit = latest_audit_for_target(&h.pool, target_id)
        .await
        .expect("audit");
    assert_eq!(audit.0, "update");
    assert_eq!(audit.1.as_ref().unwrap()["user_email"], "old@example.com");
    assert_eq!(audit.2.as_ref().unwrap()["user_email"], "new@example.com");

    // What GET answers, edited and sent back whole; a misspelt field is not
    // taken for one of its own.
    let user = format!("{}/admin/v1/users/{}", h.base_url, target_id);
    let request = client().get(&user).bearer_auth(&jwt);
    let mut body: Value = request.send().await.unwrap().json().await.unwrap();
    body["groups"] = json!(["ops"]);
    let send = async |body: &Value| {
        let request = client().patch(&user).bearer_auth(&jwt).json(body);
        request.send().await.unwrap()
    };
    let resp = send(&body).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let changed: Value = resp.json().await.unwrap();
    assert_eq!(changed["groups"], json!(["ops"]));
    assert_eq!(changed["user_sub"], target_sub);
    body["group"] = json!(["admins"]);
    assert_eq!(send(&body).await.status(), StatusCode::BAD_REQUEST);

    // Another user's body on this id: the ids were mixed up, nobody gets the
    // groups.
    let audited = latest_audit_for_target(&h.pool, target_id).await;
    for mut mixed_up in [
        json!({ "user_sub": admin_sub }),
        json!({ "user_sub": null }),
        json!({ "id": Uuid::new_v4() }),
    ] {
        mixed_up["groups"] = json!(["admins"]);
        let resp = send(&mixed_up).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{mixed_up}");
        let refused: Value = resp.json().await.unwrap();
        assert_eq!(refused["error"]["code"], "invalid_request", "{refused}");
    }
    let request = client().get(&user).bearer_auth(&jwt);
    let unchanged: Value = request.send().await.unwrap().json().await.unwrap();
    assert_eq!(unchanged, changed);
    assert_eq!(latest_audit_for_target(&h.pool, target_id).await, audited);

    // A list ignores a query parameter it does not know (3.0 will not).
    let page = client()
        .get(format!("{}/admin/v1/users?limit=1&ofset=5", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page: Vec<Value> = page.json().await.unwrap();
    assert_eq!(page.len(), 1);

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn delete_soft_deletes_and_audits() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let create: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "doomed@example.com",
            "groups": [],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_id: Uuid = create["id"].as_str().unwrap().parse().unwrap();

    let resp = client()
        .delete(format!("{}/admin/v1/users/{}", h.base_url, target_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = client()
        .get(format!("{}/admin/v1/users/{}", h.base_url, target_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let audit = latest_audit_for_target(&h.pool, target_id)
        .await
        .expect("audit");
    assert_eq!(audit.0, "delete");
    assert!(audit.1.is_some(), "delete row must carry before");
    assert!(audit.2.is_none(), "delete row must omit after");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn list_excludes_soft_deleted() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let alive_sub = format!("alive-e2e-{}", Uuid::new_v4().simple());
    let dead_sub = format!("dead-e2e-{}", Uuid::new_v4().simple());
    h.track(alive_sub.clone());
    h.track(dead_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    let alive: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "user_sub": alive_sub, "user_email": "a@example.com", "groups": [] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dead: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "user_sub": dead_sub, "user_email": "d@example.com", "groups": [] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dead_id: Uuid = dead["id"].as_str().unwrap().parse().unwrap();
    let _ = client()
        .delete(format!("{}/admin/v1/users/{}", h.base_url, dead_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let list: Vec<Value> = client()
        .get(format!("{}/admin/v1/users?limit=1000", h.base_url)) // shared table: past one default page
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let subs: Vec<&str> = list
        .iter()
        .map(|u| u["user_sub"].as_str().unwrap())
        .collect();
    assert!(
        subs.iter()
            .any(|s| *s == alive["user_sub"].as_str().unwrap()),
        "alive present"
    );
    assert!(
        !subs
            .iter()
            .any(|s| *s == dead["user_sub"].as_str().unwrap()),
        "dead excluded"
    );

    h.cleanup().await;
}

/// ADM1: a read-only GET must NOT create a `permissions_users` row for the
/// acting admin. Previously the middleware unconditionally upserted the actor
/// row; after ADM1 that upsert moved inside mutation transactions (POST /
/// PATCH / DELETE). A GET handler never opens one, so a brand-new admin sub
/// that only ever GETs should remain absent from `permissions_users`.
#[tokio::test]
#[serial_test::parallel(world)]
async fn get_does_not_write_user_row() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    // Use a unique sub that has NEVER been written via a mutation.
    let admin_sub = format!("admin-get-only-{}", uuid::Uuid::new_v4().simple());
    // Track for cleanup (in case we regress and accidentally insert the row).
    h.track(admin_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin-get@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    // List call — read-only GET. Must succeed for an admin.
    let resp = client()
        .get(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "GET list must succeed for admin"
    );

    // The GET must NOT have written a `permissions_users` row for this admin.
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_users WHERE user_sub = $1)")
            .bind(&admin_sub)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
    assert!(
        !exists,
        "GET must not create a permissions_users row for the admin actor"
    );

    h.cleanup().await;
}

/// Audit write must fail the request AND roll back the data write. The
/// production middleware always provides a non-empty `request_id`, so to
/// exercise the rollback path we bypass that middleware and inject an
/// AdminActor with an empty request_id — which trips the
/// `permissions_audit_request_id_not_empty` CHECK from migration 0005.
///
/// This is the integration test deferred from #51 (PR #65).
#[tokio::test]
#[serial_test::parallel(world)]
async fn audit_write_failure_rolls_back_user_write() {
    let pool = state_pool().await;
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(pool.clone()));

    let admin_email = format!("admin-rollback-{}@example.com", Uuid::new_v4().simple());
    let admin_sub = format!("admin-rollback-{}", Uuid::new_v4().simple());

    let target_sub = format!("target-rollback-{}", Uuid::new_v4().simple());

    let users_state = UsersState {
        repo: repo.clone(),
        state_db: pool.clone(),
        cache: PermissionsCache::new(repo.clone(), Duration::from_secs(60)),
        sessions: SessionStore::new(pool.clone()),
    };
    // The handler upserts the actor inside the transaction, so the actor
    // row is not pre-seeded here. The empty request_id trips the CHECK on
    // permissions_audit.request_id (migration 0005), causing the transaction
    // — including the upserted actor row and the target user write — to roll back.
    let actor = AdminActor {
        sub: admin_sub.clone(),
        email: admin_email.clone(),
        groups: vec![ADMIN_GROUP.to_string()],
        // Empty — trips the CHECK on permissions_audit.request_id, forcing
        // the transaction to roll back.
        request_id: String::new(),
    };

    // The production `/admin/v1/users` route stacks `require_admin_group` over
    // the handler; that middleware always produces a non-empty request_id, so
    // it can't reach this rollback path. The test wires a bespoke router that
    // injects the bad actor directly into request extensions and routes to
    // the same handler the production router uses.
    let app: Router = Router::new()
        .route("/users", axum::routing::post(admin::users::create))
        .layer(axum_mw::from_fn({
            let actor = actor.clone();
            move |mut req: Request, next: Next| {
                let actor = actor.clone();
                async move {
                    req.extensions_mut().insert(actor);
                    next.run(req).await
                }
            }
        }))
        .with_state(users_state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let resp = client()
        .post(format!("{base_url}/users"))
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "target@example.com",
            "groups": [],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

    // Data row must NOT exist — the transaction rolled back when the audit
    // CHECK constraint blew up the audit INSERT.
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_users WHERE user_sub = $1)")
            .bind(&target_sub)
            .fetch_one(&pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
    assert!(
        !exists,
        "user row must roll back when the audit write fails"
    );

    // Cleanup admin seed.
    delete_permissions_user(&pool, &admin_sub).await;
}

/// Malformed JSON body must surface as the stable admin-error envelope
/// (`invalid_request` + `request_id`), not Axum's default 400/422. Belt-and-
/// suspenders for the contract the docs sell: every admin failure carries a
/// stable code AND a request_id, so an operator can paste the id into Loki
/// and grep all three places (response, log, audit). Pairs with the fallible
/// extractor change in `src/transport/admin/users.rs`.
#[tokio::test]
#[serial_test::parallel(world)]
async fn malformed_json_returns_invalid_request_envelope() {
    let (h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .header("content-type", "application/json")
        .body("{not valid json")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");
    assert!(
        body["error"]["request_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "every admin error envelope must carry request_id"
    );

    // Defensive: middleware upserts the admin actor row before the handler
    // sees the body, so clean it up.
    let _ = sqlx::query("DELETE FROM permissions_users WHERE user_sub = $1")
        .bind(&admin_sub)
        .execute(&h.pool)
        .await;
}

/// Invalid UUID in `:id` must also produce the stable admin-error envelope.
#[tokio::test]
#[serial_test::parallel(world)]
async fn invalid_path_id_returns_invalid_request_envelope() {
    let (h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    let resp = client()
        .get(format!("{}/admin/v1/users/not-a-uuid", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");
    assert!(
        body["error"]["request_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "every admin error envelope must carry request_id"
    );

    let _ = sqlx::query("DELETE FROM permissions_users WHERE user_sub = $1")
        .bind(&admin_sub)
        .execute(&h.pool)
        .await;
}

/// `admin.enabled = false` keeps the entire `/admin/*` surface unmounted —
/// the request hits axum's default 404, not the admin error JSON. Belt-and-
/// suspenders for YAML-only installs that explicitly opt out (spec 12
/// §"Admin API"). Pairs with the enabled-path coverage above.
#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_disabled_returns_404_on_admin_routes() {
    let pool = state_pool().await;
    // Same YAML as the enabled tests but with admin block explicitly disabled.
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(pool.clone()));
    let gw = GatewayBuilder::new(EMPTY_YAML)
        .admin(ADMIN_GROUP, false)
        .repo(repo)
        .spawn(pool.clone())
        .await;
    let (base_url, auth_config, sessions) = (gw.url, gw.auth_config, gw.sessions);

    // Mint an admin-group bearer so we can prove the 404 is from "unmounted
    // route", not "auth failed" — otherwise this test would also pass on a
    // broken build that left the surface mounted but rejected the caller.
    let admin_sub = format!("admin-disabled-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &sessions,
        &auth_config.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    for path in [
        "/admin/v1/users",
        "/admin/v1/users/00000000-0000-0000-0000-000000000000",
    ] {
        let resp = client()
            .get(format!("{base_url}{path}"))
            .bearer_auth(&jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "{path} must be unmounted when admin.enabled=false"
        );
    }

    // Cleanup any row the admin's bearer would have created (none, since
    // the admin upsert lives behind the middleware — but defensive cleanup
    // keeps the test independent of that contract).
    delete_permissions_user(&pool, &admin_sub).await;
}

/// Boot the gateway with the resolver cache wired up, so admin mutations
/// can be observed to invalidate cached authz decisions. Thin wrapper over
/// [`spawn_gateway_inner`] — the only real difference from [`spawn_gateway`]
/// is the wired-in cache.
async fn spawn_gateway_with_cache() -> (Harness, PermissionsCache, AuthConfig, SessionStore) {
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(state_pool().await));
    // 60s TTL keeps the "before" cache entry fresh for the whole test — we
    // rely on the invalidation, not TTL expiry, to prove the drop.
    let cache = PermissionsCache::new(repo, Duration::from_secs(60));
    let (h, cfg, sessions) = spawn_gateway_inner(Some(cache.clone())).await;
    (h, cache, cfg, sessions)
}

/// Poll `cache.get_for` until the grant count reaches `want` or we exhaust
/// the retry budget. Invalidation runs on a `tokio::spawn`ed task (so a
/// client disconnect can't strand the write-lock cleanup), so the read
/// after the admin call races the invalidator — this helper waits it out.
async fn poll_cache_len(
    cache: &PermissionsCache,
    identity: &Identity,
    want: usize,
) -> Arc<Vec<db_mcp_gateway::config::Grant>> {
    let mut attempts = 0;
    loop {
        let grants = cache.get_for(identity).await.expect("cache load");
        if grants.len() == want || attempts >= 40 {
            return grants;
        }
        attempts += 1;
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn latest_audit_action(pool: &PgPool, target_id: Uuid) -> Option<String> {
    latest_audit_for_target(pool, target_id)
        .await
        .map(|(action, _, _, _, _)| action)
}

/// **Cache invalidation on PATCH.** A cached authz decision for a user
/// must NOT survive a PATCH on that user's row. Group changes flip
/// constraint-merge results, and even email-only patches invalidate
/// because we never want the cache to lag a mutation admins observe.
///
/// Setup: seed a user via admin, warm the cache (0 grants), add a grant
/// out-of-band via the repo (bypasses the admin-endpoint invalidation),
/// then PATCH the user. If the PATCH fires the invalidation, the next
/// `get_for` reloads from the DB and sees the out-of-band grant.
#[tokio::test]
#[serial_test::parallel(world)]
async fn patch_invalidates_cached_authz_for_user() {
    let (mut h, cache, auth_cfg, sessions) = spawn_gateway_with_cache().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-cache-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    // Seed target user via admin API so cache invalidation on the create
    // path is exercised alongside the eventual PATCH.
    let create: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "cache@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_id: Uuid = create["id"].as_str().unwrap().parse().unwrap();

    let identity = Identity {
        session_id: SessionId::new(),
        user_sub: target_sub.clone(),
        user_email: "cache@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    };

    // Warm the cache with the pre-patch state: no grants.
    let initial = cache.get_for(&identity).await.expect("cache warm");
    assert!(initial.is_empty(), "target user starts with no grants");

    // Add a database + grant directly via the repo. This intentionally
    // bypasses the admin endpoint's cache invalidation so we can prove
    // the PATCH below is what drops the stale entry.
    let repo = PgPermissionsRepo::new(h.pool.clone());
    let db_row = repo
        .create_database(
            "prod",
            &format!("cache-app-{}", Uuid::new_v4().simple()),
            DbType::Postgres,
        )
        .await
        .expect("seed database");
    let db_id = db_row.id;
    let grant = repo
        .create_grant(
            target_id,
            GrantTarget::Specific { database_id: db_id },
            GrantAction::QueryRead,
            json!({ "row_limit": 100 }),
        )
        .await
        .expect("seed grant");

    // Cache still returns 0 — TTL is 60s and no invalidation has fired.
    let stale = cache.get_for(&identity).await.expect("cache still stale");
    assert!(
        stale.is_empty(),
        "cache must return the pre-warmed empty set until an invalidation fires"
    );

    // PATCH the user — this is the invalidation trigger under test.
    let resp = client()
        .patch(format!("{}/admin/v1/users/{}", h.base_url, target_id))
        .bearer_auth(&jwt)
        .json(&json!({ "user_email": "cache2@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Post-PATCH: the fire-and-forget invalidation lands, the next
    // `get_for` reloads from the DB, and the out-of-band grant appears.
    let after = poll_cache_len(&cache, &identity, 1).await;
    assert_eq!(
        after.len(),
        1,
        "PATCH must invalidate the cache entry; got {after:?}"
    );

    // Mutation audit row landed (belt-and-suspenders — CLAUDE.md #4).
    assert_eq!(
        latest_audit_action(&h.pool, target_id).await.as_deref(),
        Some("update"),
        "PATCH must write an update audit row"
    );

    // Cleanup: revoke the grant + drop the database we seeded directly.
    let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
        .bind(grant.id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_grants WHERE id = $1")
        .bind(grant.id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    h.cleanup().await;
}

/// **Cache invalidation on DELETE.** A soft-deleted user's cached grants
/// must not keep landing authz decisions until the TTL expires. Seed a
/// user + grant, warm the cache (sees the grant), DELETE the user, then
/// prove the cache reflects the deletion (loader returns empty for the
/// missing user).
#[tokio::test]
#[serial_test::parallel(world)]
async fn delete_invalidates_cached_authz_for_user() {
    let (mut h, cache, auth_cfg, sessions) = spawn_gateway_with_cache().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-cache-del-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    // Seed target user + a real grant so the "before" cache state is
    // non-empty — that way the assertion after DELETE proves the entry
    // was dropped, not just that a fresh load happened to return empty.
    let create: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": target_sub,
            "user_email": "doomed@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let target_id: Uuid = create["id"].as_str().unwrap().parse().unwrap();

    let repo = PgPermissionsRepo::new(h.pool.clone());
    let db_row = repo
        .create_database(
            "prod",
            &format!("del-cache-app-{}", Uuid::new_v4().simple()),
            DbType::Postgres,
        )
        .await
        .expect("seed database");
    let db_id = db_row.id;
    let grant = repo
        .create_grant(
            target_id,
            GrantTarget::Specific { database_id: db_id },
            GrantAction::QueryRead,
            json!({ "row_limit": 100 }),
        )
        .await
        .expect("seed grant");

    let identity = Identity {
        session_id: SessionId::new(),
        user_sub: target_sub.clone(),
        user_email: "doomed@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    };

    // Warm cache — we should see the seeded grant.
    let initial = cache.get_for(&identity).await.expect("cache warm");
    assert_eq!(initial.len(), 1, "pre-delete cache carries the grant");

    // DELETE the user.
    let resp = client()
        .delete(format!("{}/admin/v1/users/{}", h.base_url, target_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // Post-DELETE: the fire-and-forget invalidation lands, the next
    // `get_for` reloads, and the loader returns empty because the user
    // row is now soft-deleted (get_user_by_sub returns None).
    let after = poll_cache_len(&cache, &identity, 0).await;
    assert!(
        after.is_empty(),
        "DELETE must invalidate the cache entry; got {after:?}"
    );

    // Mutation audit row landed.
    assert_eq!(
        latest_audit_action(&h.pool, target_id).await.as_deref(),
        Some("delete"),
        "DELETE must write a delete audit row"
    );

    // Cleanup the seeded grant + database.
    let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
        .bind(grant.id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_grants WHERE id = $1")
        .bind(grant.id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    h.cleanup().await;
}

/// **Database mutations full-flush every user.** A PATCH or DELETE on
/// `/admin/v1/databases/{id}` fires `PermissionsCache::invalidate_all` —
/// per-user invalidation isn't enough because a database row change (rename,
/// soft-delete) can reach any user whose grants reference it. This test
/// warms cached authz for two distinct identities, mutates the database
/// through both PATCH and DELETE, and proves both users' entries reload.
#[tokio::test]
#[serial_test::parallel(world)]
async fn database_mutations_flush_all_cached_authz_for_all_users() {
    let (mut h, cache, auth_cfg, sessions) = spawn_gateway_with_cache().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let user_a_sub = format!("target-e2e-db-a-{}", Uuid::new_v4().simple());
    let user_b_sub = format!("target-e2e-db-b-{}", Uuid::new_v4().simple());
    h.track(user_a_sub.clone());
    h.track(user_b_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    // Seed two distinct users via the admin API.
    let user_a: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": user_a_sub,
            "user_email": "a@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_a_id: Uuid = user_a["id"].as_str().unwrap().parse().unwrap();

    let user_b: Value = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "user_sub": user_b_sub,
            "user_email": "b@example.com",
            "groups": ["engineers"],
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let user_b_id: Uuid = user_b["id"].as_str().unwrap().parse().unwrap();

    // Seed the database via the admin API so PATCH/DELETE below hit the
    // real handler (and the real flush path).
    let db: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": flush_db("app"),
            "db_type": "postgres",
        }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let db_id: Uuid = db["id"].as_str().unwrap().parse().unwrap();

    let identity_a = Identity {
        session_id: SessionId::new(),
        user_sub: user_a_sub.clone(),
        user_email: "a@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    };
    let identity_b = Identity {
        session_id: SessionId::new(),
        user_sub: user_b_sub.clone(),
        user_email: "b@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    };

    // Warm both users' cache entries with the pre-mutation state (0 grants).
    assert!(cache.get_for(&identity_a).await.unwrap().is_empty());
    assert!(cache.get_for(&identity_b).await.unwrap().is_empty());

    // Add a grant per user directly via the repo — bypasses admin API
    // invalidation so the DB-endpoint flush is what drops the stale entries.
    let repo = PgPermissionsRepo::new(h.pool.clone());
    let grant_a = repo
        .create_grant(
            user_a_id,
            GrantTarget::Specific { database_id: db_id },
            GrantAction::QueryRead,
            json!({ "row_limit": 100 }),
        )
        .await
        .expect("seed grant a");
    let grant_b = repo
        .create_grant(
            user_b_id,
            GrantTarget::Specific { database_id: db_id },
            GrantAction::QueryRead,
            json!({ "row_limit": 100 }),
        )
        .await
        .expect("seed grant b");

    // Both users' caches still stale: TTL is 60s and no invalidation fired.
    assert!(cache.get_for(&identity_a).await.unwrap().is_empty());
    assert!(cache.get_for(&identity_b).await.unwrap().is_empty());

    // PATCH the database — `invalidate_all` should fire.
    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, db_id))
        .bearer_auth(&jwt)
        .json(&json!({ "db_name": flush_db("renamed") }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Post-PATCH: both users' entries drop, reload, and now see their grant.
    let a_after_patch = poll_cache_len(&cache, &identity_a, 1).await;
    assert_eq!(
        a_after_patch.len(),
        1,
        "database PATCH must reach user A: {a_after_patch:?}"
    );
    let b_after_patch = poll_cache_len(&cache, &identity_b, 1).await;
    assert_eq!(
        b_after_patch.len(),
        1,
        "database PATCH must reach user B: {b_after_patch:?}"
    );

    // Update audit row landed for the database (CLAUDE.md #4).
    assert_eq!(
        latest_audit_action(&h.pool, db_id).await.as_deref(),
        Some("update"),
        "PATCH must write an update audit row"
    );

    // DELETE the database — full flush again. The loader drops grants
    // pointing at soft-deleted db rows, so both users should reload to 0.
    let resp = client()
        .delete(format!("{}/admin/v1/databases/{}", h.base_url, db_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let a_after_delete = poll_cache_len(&cache, &identity_a, 0).await;
    assert!(
        a_after_delete.is_empty(),
        "database DELETE must reach user A: {a_after_delete:?}"
    );
    let b_after_delete = poll_cache_len(&cache, &identity_b, 0).await;
    assert!(
        b_after_delete.is_empty(),
        "database DELETE must reach user B: {b_after_delete:?}"
    );

    // Delete audit row landed for the database.
    assert_eq!(
        latest_audit_action(&h.pool, db_id).await.as_deref(),
        Some("delete"),
        "DELETE must write a delete audit row"
    );

    // Cleanup the seeded grants + database + their audit rows.
    for gid in [grant_a.id, grant_b.id] {
        let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
            .bind(gid)
            .execute(&h.pool)
            .await;
        let _ = sqlx::query("DELETE FROM permissions_grants WHERE id = $1")
            .bind(gid)
            .execute(&h.pool)
            .await;
    }
    let _ = sqlx::query("DELETE FROM permissions_audit WHERE target_id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
        .bind(db_id)
        .execute(&h.pool)
        .await;
    h.cleanup().await;
}

/// `GET /admin/v1/users` used to return every live row (#136). It now takes a
/// bounded window, defaulting to `Page::DEFAULT_LIMIT` and clamping an
/// oversized ask rather than rejecting it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn list_honours_limit_query_param() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-page-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;

    for _ in 0..3 {
        let target_sub = format!("page-{}", Uuid::new_v4().simple());
        h.track(target_sub.clone());
        let resp = client()
            .post(format!("{}/admin/v1/users", h.base_url))
            .bearer_auth(&jwt)
            .json(&json!({
                "user_sub": target_sub,
                "user_email": "page@example.com",
                "groups": ["engineers"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    let page: Value = client()
        .get(format!("{}/admin/v1/users?limit=2", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        page.as_array().map(Vec::len),
        Some(2),
        "limit must bound the response: {page}"
    );

    // Clamped, not rejected — same treatment every other caller-supplied
    // bound gets in this gateway.
    let huge = client()
        .get(format!("{}/admin/v1/users?limit=999999999", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(huge.status(), StatusCode::OK);

    // A non-numeric limit is a genuine client mistake, not a clamp case.
    let bad = client()
        .get(format!("{}/admin/v1/users?limit=abc", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    let err: Value = bad.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request", "{err}");

    h.cleanup().await;
}

/// A YAML service identity's authority is exactly its YAML group, so the
/// admin API refuses to register one as a DB-grant-bearing user.
#[tokio::test]
#[serial_test::parallel(world)]
async fn create_rejects_service_subject() {
    let (h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let sub = format!("service:bot-{}", Uuid::new_v4().simple());
    let resp = client()
        .post(format!("{}/admin/v1/users", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "user_sub": sub, "user_email": "bot@example.com" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_users WHERE user_sub = $1)")
            .bind(&sub)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .get(0);
    assert!(!exists, "a refused service subject writes no row");
    delete_permissions_user(&h.pool, &admin_sub).await;
}

/// A re-POST of an existing subject is an upsert and must drop that
/// subject's cached grant set like any other user mutation.
#[tokio::test]
#[serial_test::parallel(world)]
async fn repeat_create_invalidates_cached_authz_for_user() {
    let (mut h, cache, auth_cfg, sessions) = spawn_gateway_with_cache().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-recreate-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let post = || {
        client()
            .post(format!("{}/admin/v1/users", h.base_url))
            .bearer_auth(&jwt)
            .json(&json!({ "user_sub": target_sub, "user_email": "re@example.com" }))
            .send()
    };
    let created: Value = post().await.unwrap().json().await.unwrap();
    let target_id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
    let identity = identity_for(&target_sub);
    assert!(cache.get_for(&identity).await.unwrap().is_empty());

    let repo = PgPermissionsRepo::new(h.pool.clone());
    let (db_id, grant_id) = seed_grant(&repo, target_id, "recreate").await;
    assert!(
        cache.get_for(&identity).await.unwrap().is_empty(),
        "still cached"
    );

    assert_eq!(post().await.unwrap().status(), StatusCode::OK);
    assert_eq!(poll_cache_len(&cache, &identity, 1).await.len(), 1);

    drop_seeded(&h.pool, db_id, grant_id).await;
    h.cleanup().await;
}

/// Deleting a user revokes every grant it holds in the same transaction,
/// with a `delete` audit row per grant.
#[tokio::test]
#[serial_test::parallel(world)]
async fn delete_cascades_grant_revocation_with_audit_rows() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    let target_sub = format!("target-e2e-cascade-{}", Uuid::new_v4().simple());
    h.track(target_sub.clone());
    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let repo = PgPermissionsRepo::new(h.pool.clone());
    let user = repo
        .upsert_user(&target_sub, "cascade@example.com", &[])
        .await
        .unwrap();
    let (db_id, grant_id) = seed_grant(&repo, user.id, "cascade").await;

    let resp = client()
        .delete(format!("{}/admin/v1/users/{}", h.base_url, user.id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let revoked: bool =
        sqlx::query("SELECT revoked_at IS NOT NULL FROM permissions_grants WHERE id = $1")
            .bind(grant_id)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .get(0);
    assert!(revoked, "user delete must revoke its grants");
    let audit: (String, Option<Value>, Option<Value>) = sqlx::query(
        "SELECT action, before, after FROM permissions_audit \
         WHERE target_id = $1 AND target_type = 'grant'",
    )
    .bind(grant_id)
    .fetch_one(&h.pool)
    .await
    .map(|r| (r.get("action"), r.get("before"), r.get("after")))
    .unwrap();
    assert_eq!(audit.0, "delete");
    assert_eq!(audit.1.unwrap()["id"], grant_id.to_string());
    assert!(audit.2.is_none());

    drop_seeded(&h.pool, db_id, grant_id).await;
    h.cleanup().await;
}

fn identity_for(sub: &str) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: sub.to_string(),
        user_email: "e2e@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: db_mcp_gateway::auth::IdentityKind::Sso,
    }
}

/// Seed a database + specific grant out of band (no admin invalidation).
async fn seed_grant(repo: &PgPermissionsRepo, user_id: Uuid, tag: &str) -> (Uuid, Uuid) {
    let db = repo
        .create_database(
            "prod",
            &format!("{tag}-app-{}", Uuid::new_v4().simple()),
            DbType::Postgres,
        )
        .await
        .expect("seed database");
    let grant = repo
        .create_grant(
            user_id,
            GrantTarget::Specific { database_id: db.id },
            GrantAction::QueryRead,
            json!({}),
        )
        .await
        .expect("seed grant");
    (db.id, grant.id)
}

async fn drop_seeded(pool: &PgPool, db_id: Uuid, grant_id: Uuid) {
    for id in [grant_id, db_id] {
        delete_permissions_audit(pool, id).await;
    }
    let _ = sqlx::query("DELETE FROM permissions_grants WHERE id = $1")
        .bind(grant_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
        .bind(db_id)
        .execute(pool)
        .await;
}

/// Plan 101 slice 09 step 1: admin routes share the bearer-gated per-identity
/// concurrency cap. Hold `DEFAULT_MAX_CONCURRENT_PER_IDENTITY` admin writes
/// in flight (blocked on the admin's own row lock) and the next one is shed
/// with `429 concurrency_limit_exceeded`, never queued.
#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_routes_are_concurrency_capped_per_identity() {
    use db_mcp_gateway::config::DEFAULT_MAX_CONCURRENT_PER_IDENTITY as CAP;

    // One connection per blocked request, plus headroom: the requests must
    // wait on the row lock, not on pool checkout.
    let size = std::num::NonZeroU32::new(u32::try_from(CAP).unwrap() + 4).unwrap();
    let pool = db_mcp_gateway::state::connect(&common::env::state_db_url(), size)
        .await
        .expect("state DB up");
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(pool.clone()));
    let gw = GatewayBuilder::new(&admin_yaml())
        .admin(ADMIN_GROUP, true)
        .repo(repo)
        .spawn(pool.clone())
        .await;
    let admin_sub = format!("admin-e2e-cap-{}", Uuid::new_v4().simple());
    let jwt = mint_session(
        &gw.sessions,
        &gw.auth_config.session_signing_key,
        &admin_sub,
        "cap@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    // The held requests stay blocked for the whole setup, which on a loaded
    // runner outlasts `client()`'s 5 s timeout: a timed-out request frees
    // its slot and the "shed" request is admitted instead. Outlive it.
    let patient = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap();
    let next_db = AtomicUsize::new(0);
    let post_db = || {
        patient
            .post(format!("{}/admin/v1/databases", gw.url))
            .bearer_auth(&jwt)
            .json(&json!({
                "server": "cap",
                "db_name": cap_db(next_db.fetch_add(1, Ordering::Relaxed)),
                "db_type": "postgres",
            }))
            .send()
    };
    // First write creates the admin's row so there is a row to lock.
    let first: Value = post_db().await.unwrap().json().await.unwrap();
    let mut db_ids = vec![first["id"].as_str().unwrap().parse::<Uuid>().unwrap()];

    let mut lock = pool.begin().await.unwrap();
    let locker: i32 = sqlx::query("SELECT pg_backend_pid()")
        .fetch_one(&mut *lock)
        .await
        .unwrap()
        .get(0);
    sqlx::query("SELECT id FROM permissions_users WHERE user_sub = $1 FOR UPDATE")
        .bind(&admin_sub)
        .execute(&mut *lock)
        .await
        .unwrap();

    let held: Vec<_> = (0..CAP).map(|_| tokio::spawn(post_db())).collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let blocked: i64 = sqlx::query(
            // Row-lock waiters queue behind each other, so count every
            // backend whose wait chain reaches our lock, not only direct waiters.
            "WITH RECURSIVE w(pid) AS ( \
                 SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) \
                 UNION \
                 SELECT a.pid FROM pg_stat_activity a, w WHERE w.pid = ANY(pg_blocking_pids(a.pid)) \
             ) SELECT count(*) FROM w",
        )
        .bind(locker)
        .fetch_one(&pool)
        .await
        .unwrap()
        .get(0);
        if blocked >= i64::try_from(CAP).unwrap() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            let activity: Vec<String> = sqlx::query(
                "SELECT pid::text || ' ' || coalesce(wait_event_type, '-') || ' ' || \
                        coalesce(state, '-') || ' ' || left(query, 70) || ' blk=' || \
                        pg_blocking_pids(pid)::text \
                 FROM pg_stat_activity WHERE datname = current_database()",
            )
            .fetch_all(&pool)
            .await
            .unwrap()
            .iter()
            .map(|r| r.get(0))
            .collect();
            panic!("only {blocked} blocked (locker {locker}): {activity:#?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let shed = post_db().await.unwrap();
    assert_eq!(shed.status(), StatusCode::TOO_MANY_REQUESTS);
    let body: Value = shed.json().await.unwrap();
    assert_eq!(
        body["error"]["code"], "concurrency_limit_exceeded",
        "{body}"
    );

    lock.rollback().await.unwrap();
    for h in held {
        let resp = h.await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);
        let v: Value = resp.json().await.unwrap();
        db_ids.push(v["id"].as_str().unwrap().parse().unwrap());
    }
    for id in db_ids {
        delete_permissions_audit(&pool, id).await;
        let _ = sqlx::query("DELETE FROM permissions_databases WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }
    delete_permissions_user(&pool, &admin_sub).await;
}

/// Slice 08 step 2 (admin revoke): `POST /admin/v1/users/{id}/revoke-sessions`
/// kills every live session of the subject — its bearer is 401 on the next
/// call — and every login it has under way, and writes exactly one audit row
/// that counts them all, in the revoke's transaction.
#[tokio::test]
#[serial_test::parallel(world)]
async fn revoke_sessions_logs_the_subject_out_and_audits_once() {
    use crate::oauth_kill_switch_real_db::{finish_logins, start_logins};

    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    let logins = start_logins(&h.pool).await;
    let target_sub = logins.sub.clone();
    h.track(admin_sub.clone());
    h.track(target_sub.clone());
    let admin_jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let target_jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &target_sub,
        "victim@example.com",
        &["engineers".to_string()],
    )
    .await;
    let target = PgPermissionsRepo::new(h.pool.clone())
        .upsert_user(&target_sub, "victim@example.com", &[])
        .await
        .unwrap();
    let tools_list = || {
        client()
            .post(format!("{}/mcp", h.base_url))
            .bearer_auth(&target_jwt)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
    };
    assert_eq!(tools_list().await.unwrap().status(), StatusCode::OK);

    let resp = client()
        .post(format!(
            "{}/admin/v1/users/{}/revoke-sessions",
            h.base_url, target.id
        ))
        .bearer_auth(&admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(
        body,
        json!({ "revoked_sessions": 1, "revoked_refresh_tokens": 0, "revoked_logins": 2 })
    );

    assert_eq!(
        tools_list().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(finish_logins(&h.pool, &logins).await, (false, false));
    let audit_rows: i64 =
        sqlx::query("SELECT COUNT(*) FROM permissions_audit WHERE target_id = $1")
            .bind(target.id)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .get(0);
    assert_eq!(audit_rows, 1);
    let (action, before, after, _, _) = latest_audit_for_target(&h.pool, target.id)
        .await
        .expect("audit");
    assert_eq!(action, "update");
    let counts = |sessions: u32, logins: u32| {
        json!({
            "user_sub": target_sub,
            "live_sessions": sessions,
            "refresh_tokens": 0,
            "logins_in_progress": logins,
        })
    };
    assert_eq!(before, Some(counts(1, 2)));
    assert_eq!(after, Some(counts(0, 0)));

    h.cleanup().await;
}

/// The kill switch fires while a refresh rotation of the same subject has
/// written its new session and token but not committed. The revoke must wait
/// for it and end the new pair too — and still write its one audit row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn revoke_sessions_during_an_in_flight_rotation_ends_the_new_pair() {
    use crate::oauth_revoke_race_real_db::{
        InFlightRotation, chains_of, cleanup_sub, live_grants, mint_chain,
    };

    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let admin_sub = format!("admin-e2e-{}", Uuid::new_v4().simple());
    let target_sub = format!("target-e2e-race-{}", Uuid::new_v4().simple());
    h.track(admin_sub.clone());
    h.track(target_sub.clone());
    let admin_jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    let target = PgPermissionsRepo::new(h.pool.clone())
        .upsert_user(&target_sub, "victim@example.com", &[])
        .await
        .unwrap();
    let first = mint_chain(&h.pool, &target_sub).await;
    let chains = chains_of(&h.pool, &target_sub).await;

    let rotation = InFlightRotation::begin(&h.pool, &target_sub, &first).await;
    let revoke = tokio::spawn(
        client()
            .post(format!(
                "{}/admin/v1/users/{}/revoke-sessions",
                h.base_url, target.id
            ))
            .bearer_auth(&admin_jwt)
            .send(),
    );
    rotation.commit_once_blocking(&h.pool).await;
    let resp = revoke.await.expect("join").expect("revoke responds");
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["revoked_sessions"], 1, "the rotation's new session");
    assert_eq!(
        body["revoked_refresh_tokens"], 1,
        "the rotation's new token"
    );

    assert_eq!(
        live_grants(&h.pool, &target_sub).await,
        (0, 0),
        "the revoke left a live session or refresh token behind"
    );
    let audit_rows: i64 =
        sqlx::query("SELECT COUNT(*) FROM permissions_audit WHERE target_id = $1")
            .bind(target.id)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .get(0);
    assert_eq!(audit_rows, 1);
    let (action, before, after, _, _) = latest_audit_for_target(&h.pool, target.id)
        .await
        .expect("audit");
    assert_eq!(action, "update");
    assert_eq!(before.unwrap()["live_sessions"], 1);
    assert_eq!(after.unwrap()["live_sessions"], 0);

    cleanup_sub(&h.pool, &target_sub, &chains).await;
    h.cleanup().await;
}
