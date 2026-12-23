//! What a caller is told of its own write over real MCP calls: that a change
//! which was made is not to be made again to see more of it, and why and after
//! how long a fence refused it.
//!
//! Needs the state and target Postgres (`bin/dev up`).

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    GrantAction, GrantTarget, PermissionsChange, PermissionsSeed,
};
use serde_json::{Value, json};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool};

use crate::agent_walk_support::Agent;
use crate::audit_state_support::StallProxy;
use crate::common::audit::latest_audit;
use crate::common::env::{state_db_url, target_db_url};
use crate::common::gateway::{GatewayBuilder, login};
use crate::common::idp::{MockUser, spawn_mock_idp};
use crate::common::pg_target::{config_yaml, ensure_read_role};

/// `engineers` may write; `readers` may only by a grant of the store.
const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_write }
  - group: readers
    grants:
      - { server: target, database: app, action: query_read }
"#;

/// `UPDATE … RETURNING` over more rows than `limit` shows changes all of them.
/// Raising the limit, or going on from the last row, would do it once more.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_cut_answer_to_a_write_does_not_ask_for_it_again() {
    ensure_read_role().await;
    let agent = Agent::boot_with(YAML).await;
    let target = PgPool::connect(&target_db_url())
        .await
        .expect("target-db reachable; run `bin/dev up`");
    let table = format!("write_answers_{}", uuid::Uuid::new_v4().simple());
    let created =
        format!("CREATE TABLE \"{table}\" AS SELECT id, 0 AS n FROM generate_series(1, 3) id");
    sqlx::query(AssertSqlSafe(created))
        .execute(&target)
        .await
        .expect("scratch table");
    let counted = async || -> Vec<i32> {
        sqlx::query_scalar(AssertSqlSafe(format!("SELECT n FROM \"{table}\"")))
            .fetch_all(&target)
            .await
            .unwrap()
    };
    let update = async |extra: Value| {
        let sql = format!("UPDATE \"{table}\" SET n = n + 1 RETURNING id, repeat('x', 40)");
        let mut args = json!({ "server": "target", "database": "app", "sql": sql });
        for (name, value) in extra.as_object().expect("object") {
            args[name] = value.clone();
        }
        agent.call("run_query", args).await
    };

    let planned = update(json!({ "limit": 1, "dry_run": true })).await;
    assert_eq!(planned.payload["truncated"], true, "{}", planned.payload);
    let hint = planned.payload["hint"].as_str().expect("hint");
    assert!(hint.starts_with("the statement was rolled back"), "{hint}");
    assert!(!hint.contains("page"), "{hint}");
    agent.assert_audited(&planned, "dry_run").await;
    assert_eq!(counted().await, [0, 0, 0]);

    let cuts = [
        json!({ "limit": 1 }),
        json!({ "max_bytes": 60 }),
        json!({ "max_cell_bytes": 10 }),
    ];
    for (done, cut) in (1..).zip(cuts) {
        let called = update(cut.clone()).await;
        let body = &called.payload;
        assert_eq!(body["rows_affected"], 3, "{cut}: {body}");
        let hint = body["hint"].as_str().expect("hint");
        assert!(hint.starts_with("the statement ran, once"), "{cut}: {hint}");
        assert!(hint.contains("Do not send the statement again"), "{hint}");
        for advice in ["raise", "page", "`limit`"] {
            assert!(!hint.contains(advice), "{cut}: {hint}");
        }
        agent.assert_audited(&called, "success").await;
        assert_eq!(counted().await, [done; 3], "{cut}");
    }

    sqlx::query(AssertSqlSafe(format!("DROP TABLE \"{table}\"")))
        .execute(&target)
        .await
        .expect("drop scratch table");
}

/// A caller whose grant of the store can be revoked, on a gateway whose state
/// DB is behind a proxy that shows what it asks.
struct Revocable {
    url: String,
    bearer: String,
    user_sub: String,
    proxy: StallProxy,
    pool: PgPool,
    repo: PgPermissionsRepo,
    cache: PermissionsCache,
    user: uuid::Uuid,
}

impl Revocable {
    async fn boot() -> Self {
        ensure_read_role().await;
        let proxy = StallProxy::start().await;
        let size = NonZeroU32::new(5).expect("5 is non-zero");
        let pool = state::connect(&proxy.url(&state_db_url()), size)
            .await
            .expect("connects through the proxy");
        let user = MockUser {
            sub: format!("write-answers-{}", uuid::Uuid::new_v4().simple()),
            email: "write-answers@example.com".into(),
            groups: vec!["readers".into()],
        };
        let user_sub = user.sub.clone();
        let repo = PgPermissionsRepo::new(pool.clone());
        let row = repo.upsert_user(&user_sub, &user.email, &[]).await.unwrap();
        // Longer than the test: only a revocation ends the cached grant.
        let store = Arc::new(PgPermissionsRepo::new(pool.clone()));
        let cache = PermissionsCache::new(store, Duration::from_secs(600));
        let idp = spawn_mock_idp("test-client", "test-secret", user).await;
        let gateway = GatewayBuilder::new(&config_yaml(YAML))
            .idp(&idp)
            .cache(cache.clone())
            .spawn(pool.clone())
            .await;
        Self {
            bearer: login(&gateway.url).await,
            url: gateway.url,
            user_sub,
            proxy,
            pool,
            repo,
            cache,
            user: row.id,
        }
    }

    async fn changed(&self) {
        let change = PermissionsChange::User(self.user_sub.clone());
        self.cache.apply(&change).await;
    }

    async fn grant(&self) -> uuid::Uuid {
        let target = GrantTarget::Wildcard {
            server: "target".into(),
        };
        let action = GrantAction::QueryWrite;
        let grant = self.repo.create_grant(self.user, target, action, json!({}));
        let grant = grant.await.unwrap().id;
        self.changed().await;
        grant
    }

    /// Take the store's user and the fence `key` out of the state DB.
    async fn forget(&self, key: &str) {
        for statement in [
            "DELETE FROM permissions_grants WHERE user_id = $1",
            "DELETE FROM permissions_users WHERE id = $1",
        ] {
            let deleted = sqlx::query(statement).bind(self.user);
            deleted.execute(&self.pool).await.unwrap();
        }
        let fence = sqlx::query("DELETE FROM write_fences WHERE fence_key = $1").bind(key);
        fence.execute(&self.pool).await.unwrap();
    }

    fn call(&self, tool: &str, mut arguments: Value) -> tokio::task::JoinHandle<Value> {
        arguments["server"] = "target".into();
        arguments["database"] = "app".into();
        let request = reqwest::Client::new()
            .post(format!("{}/mcp", self.url))
            .bearer_auth(&self.bearer)
            .json(&json!({
                "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            }));
        tokio::spawn(async move {
            let response: Value = request.send().await.unwrap().json().await.unwrap();
            let text = response["result"]["content"][0]["text"].as_str();
            serde_json::from_str(text.unwrap_or_else(|| panic!("{response}"))).unwrap()
        })
    }
}

/// The turn comes after the grant ended, and by then the key is at a newer
/// epoch. Who took over is no longer this caller's to know: `forbidden`, like
/// any call of its own from now on. The audit row has the time it waited.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_caller_revoked_while_it_waits_is_not_told_the_newer_epoch() {
    for tool in ["run_query", "advance_fence"] {
        let caller = Revocable::boot().await;
        let granted = caller.grant().await;
        let key = format!("answers:{}", uuid::Uuid::new_v4().simple());
        let mut holder = PgConnection::connect(&state_db_url()).await.unwrap();
        for statement in [
            "INSERT INTO write_fences (server_name, database_name, fence_key, epoch) \
             VALUES ('target', 'app', $1, 5)",
            "BEGIN",
            "SELECT 1 FROM write_fences WHERE fence_key = $1 FOR UPDATE",
        ] {
            let query = sqlx::query(statement);
            let query = match statement {
                "BEGIN" => query,
                _ => query.bind(&key),
            };
            query.execute(&mut holder).await.unwrap();
        }

        let mut args = json!({ "fence": { "key": key, "epoch": 1 } });
        if tool == "run_query" {
            // Never sent, so it needs no table.
            args["sql"] = "INSERT INTO nowhere (n) VALUES (1)".into();
        }
        let call = caller.call(tool, args);
        // It asked in vain, so it is past its first look at the grant.
        caller.proxy.until_a_fenced_call_is_turned_away().await;
        assert!(caller.repo.revoke_grant(granted).await.unwrap());
        caller.changed().await;
        holder.close().await.unwrap();

        let body = call.await.unwrap();
        assert_eq!(body["code"], "forbidden", "{tool}: {body}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("ended while the call waited"), "{message}");
        let row = latest_audit(&caller.pool, &caller.user_sub, tool, "revoked").await;
        assert_eq!(row.outcome, "forbidden", "{tool}");
        assert!(row.elapsed_ms.is_some_and(|ms| ms > 0), "{tool}: {row:?}");
        assert_eq!(body["elapsed_ms"], json!(row.elapsed_ms), "{tool}: {body}");
        caller.forget(&key).await;
    }
}

/// A refusal of the fence is a call that took its time, in the numbers too.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_stale_fence_is_audited_with_its_time() {
    ensure_read_role().await;
    let agent = Agent::boot_with(YAML).await;
    let key = format!("answers:{}", uuid::Uuid::new_v4().simple());
    let args = |epoch: u64| {
        let fence = json!({ "key": key, "epoch": epoch });
        json!({ "server": "target", "database": "app", "fence": fence })
    };
    let newer = agent.call("advance_fence", args(5)).await;
    assert!(!newer.is_error(), "{:?}", newer.response);
    let mut write = args(1);
    write["sql"] = "INSERT INTO nowhere (n) VALUES (1)".into();
    for (tool, args) in [("run_query", write), ("advance_fence", args(1))] {
        let stale = agent.call(tool, args).await;
        assert_eq!(stale.payload["code"], "stale_fence", "{}", stale.payload);
        agent.assert_audited(&stale, "stale_fence").await;
        let gateway = &agent.gateway;
        let row = latest_audit(&gateway.state_db, &gateway.user_sub, tool, "stale").await;
        assert!(row.elapsed_ms.is_some(), "{tool}: {row:?}");
    }
    sqlx::query("DELETE FROM write_fences WHERE fence_key = $1")
        .bind(&key)
        .execute(&agent.gateway.state_db)
        .await
        .unwrap();
}
