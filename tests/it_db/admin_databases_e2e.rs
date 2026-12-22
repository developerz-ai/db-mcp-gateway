//! Integration tests for `/admin/v1/databases` (#53).
//!
//! Boots the gateway against the dev state DB (`bin/dev up`). Each test mints
//! its own session JWT directly (skipping OIDC) — mirrors the harness used by
//! `admin_users_e2e.rs`.
//!
//! Acceptance from #53:
//!  - CRUD endpoints work for admin
//!  - DSN-shaped fields in POST/PATCH are rejected (the headline criterion)
//!  - unknown `db_type` rejected; `mongo` accepted
//!  - non-admin → 403, no data row, no audit row
//!  - every write produces an audit row
//!
//! The audit-failure-rolls-back property was proven end-to-end in #52
//! (`admin_users_e2e::audit_write_failure_rolls_back_user_write`); the same
//! tx pattern is reused here, so the proof carries over without a second
//! rollback-injection test in this file.

use std::sync::Arc;
use std::time::Duration;

use crate::common::cleanup::{
    delete_permissions_audit, delete_permissions_database, delete_permissions_user,
};
use crate::common::env::state_pool;
use crate::common::gateway::GatewayBuilder;
use db_mcp_gateway::auth::{AuthConfig, SessionStore, jwt};
use db_mcp_gateway::state::permissions::{PermissionsRepo, pg::PgPermissionsRepo};
use reqwest::StatusCode;
use secrecy::SecretSlice;
use serde_json::{Value, json};
use sqlx::PgPool;
use sqlx::Row;
use uuid::Uuid;

const ADMIN_GROUP: &str = "db-mcp-gateway-admins";

/// Databases may only be registered when the config declares them, so declare
/// every server these tests register on. [`admin_yaml`] adds each harness's
/// own database names.
const ADMIN_YAML: &str = "servers:
  - name: prod
    kind: postgres
    description: admin e2e
    host: prod.example.invalid
    databases:
      - { name: app, role: ro, password: hunter2 }
  - name: staging
    kind: postgres
    description: admin e2e
    host: staging.example.invalid
    databases:
      - { name: app, role: ro, password: hunter2 }
  - name: docs
    kind: postgres
    description: admin e2e
    host: docs.example.invalid
    databases:
      - { name: app, role: ro, password: hunter2 }
permissions: []
";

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

/// Database names each harness declares per server; [`Harness::fresh_db`]
/// hands them out.
const DECLARED_PER_HARNESS: usize = 4;

/// [`ADMIN_YAML`] plus `db-<run>-<n>` on every server: unique per harness, so
/// parallel tests never collide on the live `(server, db_name)` index.
fn admin_yaml(run: &str) -> String {
    let app = "      - { name: app, role: ro, password: hunter2 }\n";
    let mut dbs = app.to_string();
    for n in 0..DECLARED_PER_HARNESS {
        dbs.push_str(&format!(
            "      - {{ name: db-{run}-{n}, role: ro, password: hunter2 }}\n"
        ));
    }
    ADMIN_YAML.replace(app, &dbs)
}

struct Harness {
    base_url: String,
    pool: PgPool,
    run: String,
    next_db: usize,
    cleanup_db_ids: Vec<Uuid>,
    cleanup_admin_subs: Vec<String>,
}

impl Harness {
    /// A database name the config declares and no other test uses.
    fn fresh_db(&mut self) -> String {
        assert!(self.next_db < DECLARED_PER_HARNESS, "declare more names");
        let name = format!("db-{}-{}", self.run, self.next_db);
        self.next_db += 1;
        name
    }

    fn track_db(&mut self, id: Uuid) {
        self.cleanup_db_ids.push(id);
    }

    fn track_admin(&mut self, sub: impl Into<String>) {
        self.cleanup_admin_subs.push(sub.into());
    }

    async fn cleanup(&self) {
        for id in &self.cleanup_db_ids {
            delete_permissions_audit(&self.pool, *id).await;
            delete_permissions_database(&self.pool, *id).await;
        }
        for sub in &self.cleanup_admin_subs {
            delete_permissions_user(&self.pool, sub).await;
        }
    }
}

async fn spawn_gateway() -> (Harness, AuthConfig, SessionStore) {
    let pool = state_pool().await;
    let repo: Arc<dyn PermissionsRepo> = Arc::new(PgPermissionsRepo::new(pool.clone()));
    let run = Uuid::new_v4().simple().to_string();
    let gw = GatewayBuilder::new(&admin_yaml(&run))
        .admin(ADMIN_GROUP, true)
        .repo(repo)
        .spawn(pool)
        .await;
    (
        Harness {
            base_url: gw.url,
            pool: gw.state_db,
            run,
            next_db: 0,
            cleanup_db_ids: Vec::new(),
            cleanup_admin_subs: Vec::new(),
        },
        gw.auth_config,
        gw.sessions,
    )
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
) -> Option<(String, Option<Value>, Option<Value>)> {
    sqlx::query(
        "SELECT action, before, after \
         FROM permissions_audit \
         WHERE target_id = $1 AND target_type = 'database' \
         ORDER BY ts DESC, id DESC LIMIT 1",
    )
    .bind(target_id)
    .fetch_optional(pool)
    .await
    .expect("audit query")
    .map(|r| {
        (
            r.try_get::<String, _>("action").unwrap(),
            r.try_get::<Option<Value>, _>("before").unwrap(),
            r.try_get::<Option<Value>, _>("after").unwrap(),
        )
    })
}

async fn admin_jwt(
    sessions: &SessionStore,
    auth_cfg: &AuthConfig,
    h: &mut Harness,
) -> (String, String) {
    let admin_sub = format!("admin-db-e2e-{}", Uuid::new_v4().simple());
    h.track_admin(admin_sub.clone());
    let jwt = mint_session(
        sessions,
        &auth_cfg.session_signing_key,
        &admin_sub,
        "admin@example.com",
        &[ADMIN_GROUP.to_string()],
    )
    .await;
    (jwt, admin_sub)
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn admin_creates_database_and_audit_row_recorded() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": h.fresh_db(),
            "db_type": "postgres",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    let id: Uuid = body["id"].as_str().unwrap().parse().unwrap();
    h.track_db(id);
    assert_eq!(body["server"], "prod");
    assert_eq!(body["db_type"], "postgres");
    assert!(
        body.get("connection_string").is_none(),
        "response must not include any DSN field"
    );

    let audit = latest_audit_for_target(&h.pool, id).await.expect("audit");
    assert_eq!(audit.0, "create");
    assert!(audit.1.is_none(), "create row before must be null");
    assert!(audit.2.is_some(), "create row after must carry payload");
    // Defense in depth: the audit payload must not contain anything DSN-shaped.
    let after = audit.2.unwrap();
    for forbidden in ["connection_string", "dsn", "password", "role"] {
        assert!(
            after.get(forbidden).is_none(),
            "audit row leaked {forbidden}: {after}"
        );
    }

    h.cleanup().await;
}

/// **Headline #53 acceptance.** A POST body carrying ANY DSN-shaped field —
/// `connection_string`, `dsn`, `password`, `role` — must be rejected at the
/// parse layer. `#[serde(deny_unknown_fields)]` on `CreateDatabaseRequest`
/// is what enforces this.
#[tokio::test]
#[serial_test::parallel(world)]
async fn post_with_dsn_field_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let target_name = h.fresh_db();

    for forbidden_field in ["connection_string", "dsn", "password", "role"] {
        let body = json!({
            "server": "prod",
            "db_name": target_name,
            "db_type": "postgres",
            forbidden_field: "should-never-be-accepted",
        });
        let resp = client()
            .post(format!("{}/admin/v1/databases", h.base_url))
            .bearer_auth(&jwt)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "body containing `{forbidden_field}` must be rejected; sent {body}"
        );
        let err: Value = resp.json().await.unwrap();
        assert_eq!(err["error"]["code"], "invalid_request");
    }

    // The data row must not exist — none of the rejected POSTs should have
    // been written.
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_databases WHERE db_name = $1)")
            .bind(&target_name)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
    assert!(!exists, "rejected POSTs must not have created any row");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn patch_with_dsn_field_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    // Create a real row first so PATCH has a target.
    let create: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": h.fresh_db(),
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
    let id: Uuid = create["id"].as_str().unwrap().parse().unwrap();
    h.track_db(id);

    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "staging",
            "connection_string": "postgres://nope:nope@h/db",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // And the row's `server` must NOT have moved to staging — the PATCH must
    // have failed at parse, never reached the handler.
    let still_prod: bool = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM permissions_databases WHERE id = $1 AND server = 'prod')",
    )
    .bind(id)
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert!(
        still_prod,
        "rejected PATCH must not have changed the row's server"
    );

    // What GET answers, sent back whole: only the fields that can change do.
    let mut row = create;
    row["db_type"] = json!("mysql");
    row["created_at"] = json!("2001-01-01T00:00:00Z");
    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .json(&row)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let changed: Value = resp.json().await.unwrap();
    assert_eq!(changed["db_type"], "mysql", "{changed}");
    assert_ne!(changed["created_at"], row["created_at"], "{changed}");
    // To another row it would do the same.
    row["id"] = json!(Uuid::new_v4());
    let patch = client().patch(format!("{}/admin/v1/databases/{id}", h.base_url));
    let resp = patch.bearer_auth(&jwt).json(&row).send().await.unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    h.cleanup().await;
}

/// Mongo targets register like any other (migration 0013).
#[tokio::test]
#[serial_test::parallel(world)]
async fn mongo_db_type_is_accepted() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;
    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "docs",
            "db_name": h.fresh_db(),
            "db_type": "mongo",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["db_type"], "mongo");
    h.track_db(body["id"].as_str().unwrap().parse().unwrap());
    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn unknown_db_type_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    // `db_type` names the target engine: postgres, mysql or mongo. Anything
    // else is a client error.
    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": h.fresh_db(),
            "db_type": "sqlite",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("db_type"),
        "error message must name the field; got {err}"
    );

    h.cleanup().await;
}

/// Regression for the #136 audit finding "permissions_databases rows named
/// `*` become wildcard grants; nothing rejects the sentinel". `"*"` is the
/// magic string the authz evaluator treats as a wildcard match
/// (`grant.server == "*"` / `grant.database == "*"`) — a database row
/// literally named `"*"` would make every `Specific`-target grant pointing
/// at it silently behave as a wildcard, an authz escalation an admin
/// creating a database named `"*"` would not expect. Both `server` and
/// `db_name` must be rejected at create; no row, no audit row either way.
#[tokio::test]
#[serial_test::parallel(world)]
async fn wildcard_sentinel_db_name_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": "*",
            "db_type": "postgres",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request");
    assert!(
        err["error"]["message"]
            .as_str()
            .unwrap()
            .contains("db_name"),
        "error message must name the field; got {err}"
    );

    // No row for the rejected create — validation must run before any INSERT
    // into `permissions_databases` (defense in depth: even if evaluation later
    // treats a `"*"` row as a wildcard, none should ever be persisted).
    let exists: bool = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM permissions_databases \
         WHERE server = $1 AND db_name = $2)",
    )
    .bind("prod")
    .bind("*")
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert!(
        !exists,
        "rejected wildcard-db_name POST must not persist a row"
    );

    // ...and no audit row either. The rejection has to happen before the
    // audited transaction opens, otherwise the spec claim in
    // `12-dynamic-permissions.md` ("leaves the store and `permissions_audit`
    // unchanged") is a lie. Scope to the exact `(server, db_name)` pair the
    // caller sent — no legitimate audit row can carry `db_name = "*"` once
    // this validation is in place, but the tighter filter keeps the assertion
    // meaningful even if a future test regresses the invariant.
    let audit_rows: i64 = sqlx::query(
        "SELECT COUNT(*) FROM permissions_audit \
         WHERE target_type = 'database' \
           AND after->>'server' = $1 \
           AND after->>'db_name' = $2",
    )
    .bind("prod")
    .bind("*")
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert_eq!(
        audit_rows, 0,
        "rejected wildcard-db_name POST must not write an audit row"
    );

    h.cleanup().await;
}

/// Same sentinel check on `server` — `grant.server == "*"` is an even wider
/// escalation than `db_name`, matching every server on the gateway rather
/// than every database on one server.
#[tokio::test]
#[serial_test::parallel(world)]
async fn wildcard_sentinel_server_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let db_name = h.fresh_db();
    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "*",
            "db_name": db_name,
            "db_type": "postgres",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request");
    assert!(
        err["error"]["message"].as_str().unwrap().contains("server"),
        "error message must name the field; got {err}"
    );

    // No row for the rejected create — same defense-in-depth check as the
    // db_name sibling: query the state DB for the intended `(server, db_name)`
    // pair and assert nothing landed.
    let exists: bool = sqlx::query(
        "SELECT EXISTS (SELECT 1 FROM permissions_databases \
         WHERE server = $1 AND db_name = $2)",
    )
    .bind("*")
    .bind(&db_name)
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert!(
        !exists,
        "rejected wildcard-server POST must not persist a row"
    );

    // ...and no audit row for the rejected server-wildcard either — the doc
    // in `12-dynamic-permissions.md` promises the audit table stays clean on
    // rejection. Scope to the exact `(server, db_name)` pair; `db_name` is a
    // per-test UUID so this can never collide with a sibling test.
    let audit_rows: i64 = sqlx::query(
        "SELECT COUNT(*) FROM permissions_audit \
         WHERE target_type = 'database' \
           AND after->>'server' = $1 \
           AND after->>'db_name' = $2",
    )
    .bind("*")
    .bind(&db_name)
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert_eq!(
        audit_rows, 0,
        "rejected wildcard-server POST must not write an audit row"
    );

    h.cleanup().await;
}

/// The sentinel check must also apply to PATCH — renaming an existing
/// database to `"*"` is the same escalation as creating one with that name.
#[tokio::test]
#[serial_test::parallel(world)]
async fn patch_to_wildcard_sentinel_db_name_is_rejected() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let create: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": h.fresh_db(),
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
    let id: Uuid = create["id"].as_str().unwrap().parse().unwrap();
    h.track_db(id);

    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .json(&json!({ "db_name": "*" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let err: Value = resp.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn patch_updates_and_audits_before_and_after() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let original_name = h.fresh_db();
    let create: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": original_name,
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
    let id: Uuid = create["id"].as_str().unwrap().parse().unwrap();
    h.track_db(id);

    let renamed = h.fresh_db();
    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .json(&json!({ "db_name": renamed, "db_type": "mysql" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let v: Value = resp.json().await.unwrap();
    assert_eq!(v["db_name"], renamed);
    assert_eq!(v["db_type"], "mysql");
    assert_eq!(
        v["server"], "prod",
        "PATCH without `server` leaves it unchanged"
    );

    let audit = latest_audit_for_target(&h.pool, id).await.expect("audit");
    assert_eq!(audit.0, "update");
    assert_eq!(audit.1.as_ref().unwrap()["db_name"], original_name);
    assert_eq!(audit.2.as_ref().unwrap()["db_name"], renamed);
    assert_eq!(audit.1.as_ref().unwrap()["db_type"], "postgres");
    assert_eq!(audit.2.as_ref().unwrap()["db_type"], "mysql");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn delete_soft_deletes_and_audits() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let create: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({
            "server": "prod",
            "db_name": h.fresh_db(),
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
    let id: Uuid = create["id"].as_str().unwrap().parse().unwrap();
    h.track_db(id);

    let resp = client()
        .delete(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    let resp = client()
        .get(format!("{}/admin/v1/databases/{}", h.base_url, id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let audit = latest_audit_for_target(&h.pool, id).await.expect("audit");
    assert_eq!(audit.0, "delete");
    assert!(audit.1.is_some(), "delete row must carry before");
    assert!(audit.2.is_none(), "delete row must omit after");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn list_excludes_soft_deleted() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let alive_name = h.fresh_db();
    let dead_name = h.fresh_db();

    let alive: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "server": "prod", "db_name": alive_name, "db_type": "postgres" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let dead: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "server": "prod", "db_name": dead_name, "db_type": "postgres" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let alive_id: Uuid = alive["id"].as_str().unwrap().parse().unwrap();
    let dead_id: Uuid = dead["id"].as_str().unwrap().parse().unwrap();
    h.track_db(alive_id);
    h.track_db(dead_id);

    let _ = client()
        .delete(format!("{}/admin/v1/databases/{}", h.base_url, dead_id))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let list: Vec<Value> = client()
        .get(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = list
        .iter()
        .map(|d| d["db_name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&alive_name.as_str()), "alive present");
    assert!(!names.contains(&dead_name.as_str()), "dead excluded");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn non_admin_gets_403_and_no_writes() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let nonadmin_sub = format!("nonadmin-db-e2e-{}", Uuid::new_v4().simple());
    h.track_admin(nonadmin_sub.clone());

    let jwt = mint_session(
        &sessions,
        &auth_cfg.session_signing_key,
        &nonadmin_sub,
        "rando@example.com",
        &["engineers".to_string()],
    )
    .await;

    let body_name = h.fresh_db();
    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&json!({ "server": "prod", "db_name": body_name, "db_type": "postgres" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["error"]["code"], "forbidden");

    // No data row.
    let exists: bool =
        sqlx::query("SELECT EXISTS (SELECT 1 FROM permissions_databases WHERE db_name = $1)")
            .bind(&body_name)
            .fetch_one(&h.pool)
            .await
            .unwrap()
            .try_get(0)
            .unwrap();
    assert!(!exists, "non-admin must not insert a row");

    // No audit row from this caller.
    let n: i64 = sqlx::query(
        "SELECT COUNT(*) FROM permissions_audit WHERE actor_email = 'rando@example.com' \
         AND target_type = 'database'",
    )
    .fetch_one(&h.pool)
    .await
    .unwrap()
    .try_get(0)
    .unwrap();
    assert_eq!(n, 0, "non-admin 403 must not write any audit row");

    h.cleanup().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn anonymous_gets_401() {
    let (h, _, _) = spawn_gateway().await;
    let resp = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .json(&json!({ "server": "x", "db_name": "y", "db_type": "postgres" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// Registering a `(server, db_name)` pair that already exists is caller-
/// correctable input, not a gateway bug. It used to hit the
/// `permissions_databases_server_db_name_live_idx` UNIQUE index and come back
/// as `internal` (500) — #136. Spec 12 §"Error mapping" makes constraint
/// violations `invalid_request` (400).
#[tokio::test]
#[serial_test::parallel(world)]
async fn duplicate_server_db_name_is_400_not_500() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let db_name = h.fresh_db();
    let body = json!({ "server": "prod", "db_name": db_name, "db_type": "postgres" });

    let first = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), StatusCode::CREATED);
    let created: Value = first.json().await.unwrap();
    h.track_db(created["id"].as_str().unwrap().parse().unwrap());

    let second = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        StatusCode::BAD_REQUEST,
        "duplicate registration must be a client error, not a 500"
    );

    let err: Value = second.json().await.unwrap();
    assert_eq!(err["error"]["code"], "invalid_request", "{err}");
    let message = err["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("already registered"),
        "error should say what is wrong, got: {err}"
    );
    // The message is built from the caller's own input, never the DB error
    // string — no constraint/index internals may leak out. The name is random
    // and may hold any five digits itself.
    let said = message.replace(&db_name, "");
    assert!(
        !said.contains("permissions_databases") && !said.contains("23505"),
        "error leaked DB internals: {err}"
    );

    h.cleanup().await;
}

/// The UNIQUE index is partial (`WHERE deleted_at IS NULL`), so a soft-deleted
/// pair must be re-registerable. Pins that the new 400 mapping doesn't turn a
/// legitimate re-create into a rejection.
#[tokio::test]
#[serial_test::parallel(world)]
async fn soft_deleted_pair_can_be_registered_again() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let db_name = h.fresh_db();
    let body = json!({ "server": "prod", "db_name": db_name, "db_type": "postgres" });

    let created: Value = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let first_id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
    h.track_db(first_id);

    let deleted = client()
        .delete(format!("{}/admin/v1/databases/{first_id}", h.base_url))
        .bearer_auth(&jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NO_CONTENT);

    let again = client()
        .post(format!("{}/admin/v1/databases", h.base_url))
        .bearer_auth(&jwt)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        again.status(),
        StatusCode::CREATED,
        "a soft-deleted pair does not occupy the partial unique index"
    );
    let recreated: Value = again.json().await.unwrap();
    h.track_db(recreated["id"].as_str().unwrap().parse().unwrap());

    h.cleanup().await;
}

/// Renaming one database onto another live pair trips the same index through
/// the UPDATE path, so PATCH needs the same mapping as POST.
#[tokio::test]
#[serial_test::parallel(world)]
async fn patch_renaming_onto_an_existing_pair_is_400_not_500() {
    let (mut h, auth_cfg, sessions) = spawn_gateway().await;
    let (jwt, _) = admin_jwt(&sessions, &auth_cfg, &mut h).await;

    let mut ids = Vec::new();
    let mut names = Vec::new();
    for _ in 0..2 {
        let db_name = h.fresh_db();
        let created: Value = client()
            .post(format!("{}/admin/v1/databases", h.base_url))
            .bearer_auth(&jwt)
            .json(&json!({ "server": "prod", "db_name": db_name, "db_type": "postgres" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id: Uuid = created["id"].as_str().unwrap().parse().unwrap();
        h.track_db(id);
        ids.push(id);
        names.push(db_name);
    }

    // Rename the second onto the first's name.
    let resp = client()
        .patch(format!("{}/admin/v1/databases/{}", h.base_url, ids[1]))
        .bearer_auth(&jwt)
        .json(&json!({ "db_name": names[0] }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "renaming onto an existing pair must be a client error, not a 500"
    );

    // Same redaction discipline as the POST path (see
    // `duplicate_server_db_name_is_400_not_500`): the message must name the
    // effective `(server, db_name)` pair from the caller's own input, and
    // must NOT leak the constraint/index/SQLSTATE that raised the error.
    let err: Value = resp.json().await.unwrap();
    // The stable machine-readable code, not just the status — clients branch
    // on this (spec 12 §"Validation + error semantics").
    assert_eq!(err["error"]["code"], "invalid_request", "{err}");
    let message = err["error"]["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("prod") && message.contains(names[0].as_str()),
        "PATCH error must identify the conflicting pair: {err}"
    );
    // The name is random and may hold any five digits itself.
    let said = message.replace(names[0].as_str(), "");
    assert!(
        !said.contains("permissions_databases") && !said.contains("23505"),
        "PATCH error leaked DB internals: {err}"
    );

    h.cleanup().await;
}
