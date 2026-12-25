//! A caller that hangs up the first time its call has to wait. For a database
//! tool that is while its grants load: the permissions store stalls, the
//! client gives up, and the call must still leave its one audit row. Every
//! advertised tool is held to it, so one that waits for anything before the
//! audit guard is armed fails here. The store is a stand-in that never
//! answers; the audit log is real.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use async_trait::async_trait;
use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::audit::stream::StreamSinks;
use db_mcp_gateway::auth::{Identity, IdentityKind, SessionId};
use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::config::ConfigFile;
use db_mcp_gateway::exec::AdapterRegistry;
use db_mcp_gateway::mcp::protocol::{CLUSTER_TOOLS_LIST, TOOLS_LIST};
use db_mcp_gateway::state::permissions::{
    LiveGrant, Page, PermissionsDatabase, PermissionsGrant, PermissionsRepo, PermissionsUser,
    RepoError,
};
use db_mcp_gateway::tools::{RequestContext, ToolCtx, Upstream, dispatch_call};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common::audit::calls_for_request;
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::state_pool;

/// Says when a grants load began, and never finishes one.
#[derive(Debug, Default)]
struct StalledRepo {
    loading: Arc<AtomicBool>,
}

#[async_trait]
impl PermissionsRepo for StalledRepo {
    async fn get_user(&self, _: Uuid) -> Result<Option<PermissionsUser>, RepoError> {
        Ok(None)
    }

    async fn list_users(&self, _: Page) -> Result<Vec<PermissionsUser>, RepoError> {
        Ok(Vec::new())
    }

    async fn get_database(&self, _: Uuid) -> Result<Option<PermissionsDatabase>, RepoError> {
        Ok(None)
    }

    async fn list_databases(&self, _: Page) -> Result<Vec<PermissionsDatabase>, RepoError> {
        Ok(Vec::new())
    }

    async fn get_grant(&self, _: Uuid) -> Result<Option<PermissionsGrant>, RepoError> {
        Ok(None)
    }

    async fn list_grants(
        &self,
        _: Option<Uuid>,
        _: Option<Uuid>,
        _: Page,
    ) -> Result<Vec<PermissionsGrant>, RepoError> {
        Ok(Vec::new())
    }

    async fn live_grants_for_sub(&self, _: &str) -> Result<Vec<LiveGrant>, RepoError> {
        self.loading.store(true, Ordering::SeqCst);
        std::future::pending().await
    }
}

/// One Postgres and one Mongo database, for the tools whose path depends on
/// the kind. Neither is ever reached.
const YAML: &str = r#"
servers:
  - name: pg
    kind: postgres
    host: pg.invalid
    databases: [{ name: d, role: ro, password: x }]
  - name: docs
    kind: mongo
    host: docs.invalid
    databases: [{ name: d, role: ro, password: x }]
permissions:
  - group: engineers
    grants:
      - { server: "*", database: "*", action: query_read }
"#;

/// Where a tool first waits, and so what a hang-up there is audited as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstWait {
    /// On the grants of the permissions store.
    Grants,
    /// On its own audit row: its authority is the YAML's alone, and here it
    /// has none.
    AuditOfARefusal,
}

/// Arguments each tool accepts, more than one set where its path depends on
/// them.
fn calls() -> Vec<(&'static str, Value, FirstWait)> {
    use FirstWait::{AuditOfARefusal, Grants};
    let on = |server: &str, extra: Value| {
        let mut args = json!({ "server": server, "database": "d" });
        for (key, value) in extra.as_object().expect("object") {
            args[key] = value.clone();
        }
        args
    };
    let sql = json!({ "sql": "SELECT 1" });
    let uuid = Uuid::new_v4().to_string();
    let fence = json!({ "fence": { "key": "k", "epoch": 1 } });
    let cluster = |extra: Value| {
        let mut args = on("k", extra);
        args.as_object_mut().expect("object").remove("database");
        args["namespace"] = "web".into();
        args
    };
    vec![
        ("list_servers", json!({}), Grants),
        ("list_databases", json!({}), Grants),
        ("list_databases", json!({ "server": "pg" }), Grants),
        ("whoami", json!({}), Grants),
        ("describe_schema", on("pg", json!({})), Grants),
        (
            "describe_schema",
            on("pg", json!({ "detail": "full" })),
            Grants,
        ),
        ("describe_schema", on("docs", json!({})), Grants),
        // Its audit text says how much it samples, which the grants decide.
        (
            "describe_schema",
            on("docs", json!({ "detail": "full" })),
            Grants,
        ),
        ("sample_table", on("pg", json!({ "table": "t" })), Grants),
        ("explain", on("pg", sql.clone()), Grants),
        ("run_query", on("pg", sql), Grants),
        ("advance_fence", on("pg", fence), Grants),
        ("get_query_history", on("pg", json!({})), Grants),
        ("table_stats", on("pg", json!({})), Grants),
        ("db_activity", on("pg", json!({})), Grants),
        (
            "cancel_query",
            on("pg", json!({ "request_id": uuid })),
            Grants,
        ),
        (
            "k8s_get",
            cluster(json!({ "resource": "pods" })),
            AuditOfARefusal,
        ),
        ("k8s_logs", cluster(json!({ "pod": "p" })), AuditOfARefusal),
        ("k8s_events", cluster(json!({})), AuditOfARefusal),
        ("k8s_top", cluster(json!({})), AuditOfARefusal),
        (
            "rollout_status",
            cluster(json!({ "name": "web" })),
            AuditOfARefusal,
        ),
        ("logs_query", cluster(json!({})), AuditOfARefusal),
        (
            "metrics_query",
            cluster(json!({ "metric": "up" })),
            AuditOfARefusal,
        ),
        (
            "job_run",
            cluster(json!({ "cronjob": "c" })),
            AuditOfARefusal,
        ),
        (
            "k8s_restart",
            cluster(json!({ "deployment": "web" })),
            AuditOfARefusal,
        ),
        (
            "mint_kube_token",
            cluster(json!({ "service_account": "s" })),
            AuditOfARefusal,
        ),
        (
            "mint_secret",
            cluster(json!({ "secret": "s", "key": "k" })),
            AuditOfARefusal,
        ),
    ]
}

/// Dispatch `call`, drop it the first time it waits, and return whether that
/// was on the grants, and the outcomes audited for it.
async fn hang_up_at_the_first_wait(call: Value) -> (bool, Vec<String>) {
    let pool = state_pool().await;
    let repo = StalledRepo::default();
    let loading = Arc::clone(&repo.loading);
    let identity = Identity {
        session_id: SessionId::new(),
        user_sub: format!("stalled-{}", Uuid::new_v4().simple()),
        user_email: "stalled@example.com".to_string(),
        groups: vec!["engineers".to_string()],
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    };
    let config = ConfigFile::from_yaml_str(YAML).expect("yaml parses");
    let request = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Upstream::Absent,
    };
    let (registry, sinks) = (AdapterRegistry::new(), StreamSinks::default());
    let cache = PermissionsCache::new(Arc::new(repo), Duration::from_secs(30));
    let tasks = DetachedTasks::new();
    let ctx = ToolCtx {
        identity: &identity,
        config: &config,
        registry: &registry,
        permissions_cache: &cache,
        state_db: &pool,
        fence_db: &pool,
        audit_sinks: &sinks,
        detached: &tasks,
        request: &request,
    };
    let mut dispatched = Box::pin(dispatch_call(json!(1), ctx, Some(call.clone())));
    let first = std::future::poll_fn(|cx| Poll::Ready(dispatched.as_mut().poll(cx))).await;
    assert!(first.is_pending(), "{call} never waited: {first:?}");
    drop(dispatched);

    // The row of a dropped call is written by the work it left behind.
    tasks
        .drain(Duration::from_secs(10))
        .await
        .expect("the fallback audit write ends");
    let rows = calls_for_request(&pool, &request.request_id.to_string()).await;
    delete_audit_calls(&pool, &identity.user_sub).await;
    let outcomes = rows.into_iter().map(|(outcome, _)| outcome).collect();
    (loading.load(Ordering::SeqCst), outcomes)
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_hang_up_at_the_first_wait_leaves_one_audit_row_whatever_the_tool() {
    let mut lost = Vec::new();
    for (tool, arguments, wait) in calls() {
        let call = json!({ "name": tool, "arguments": arguments });
        let (on_grants, audited) = hang_up_at_the_first_wait(call.clone()).await;
        let expected = match wait {
            FirstWait::Grants => "cancelled",
            FirstWait::AuditOfARefusal => "forbidden",
        };
        if on_grants != (wait == FirstWait::Grants) || audited != [expected] {
            lost.push(format!("{call}: grants {on_grants}, audited {audited:?}"));
        }
    }
    assert!(lost.is_empty(), "{}", lost.join("\n"));
}

/// A new tool must be added to [`calls`], or the test above says nothing
/// about it.
#[test]
#[serial_test::parallel(world)]
fn every_advertised_tool_is_hung_up_on() {
    let tested: BTreeSet<&str> = calls().into_iter().map(|(tool, ..)| tool).collect();
    let advertised = [&TOOLS_LIST, &CLUSTER_TOOLS_LIST]
        .into_iter()
        .flat_map(|list| list.tools.iter().map(|tool| tool.name))
        .collect();
    assert_eq!(tested, advertised);
}
