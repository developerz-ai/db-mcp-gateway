//! An `abandoned` row the reaper writes reaches the stream sinks like any
//! other audit row: a TCP syslog receiver on loopback gets the
//! reaped row, with the id and fields of the durable `audit_calls` row.

use std::time::Duration;

use crate::common::audit::calls_for_request;
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::state_pool;
use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::audit::reaper::{self, ReapCursor};
use db_mcp_gateway::audit::stream::{StreamSinks, SyslogTransport};
use db_mcp_gateway::audit::{self, CallIntent};
use db_mcp_gateway::exec::Access;
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::TcpListener;
use uuid::Uuid;

#[tokio::test]
#[serial_test::parallel(world)]
async fn approved_call_dropped_mid_work_keeps_both_authorization_columns() {
    use std::sync::Arc;

    use db_mcp_gateway::auth::{Identity, IdentityKind, SessionId};
    use db_mcp_gateway::authz::PermissionsCache;
    use db_mcp_gateway::exec::AdapterRegistry;
    use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
    use db_mcp_gateway::tools::{RequestContext, ToolCtx, Upstream, dispatch_call};
    use serde_json::json;

    let pool = state_pool().await;
    let identity = Identity {
        session_id: SessionId::new(),
        user_sub: format!("approved-cancel-{}", Uuid::new_v4().simple()),
        user_email: "approved-cancel@example.invalid".into(),
        groups: vec!["engineers".into()],
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    };
    let config = crate::common::gateway::config_file(&crate::common::pg_target::config_yaml(
        r#"
servers:
  - name: target
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: app
        password: app-dev-only
permissions:
  - group: engineers
    grants:
      - {server: target, database: app, action: query_read}
"#,
    ));
    let registry = AdapterRegistry::new();
    let cache = PermissionsCache::new(
        Arc::new(PgPermissionsRepo::new(pool.clone())),
        Duration::from_secs(30),
    );
    let sinks = StreamSinks::default();
    let tasks = DetachedTasks::new();
    let request = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Upstream::Absent,
    };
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
    let mut call = Box::pin(dispatch_call(
        json!(1),
        ctx,
        Some(json!({"name":"run_query", "arguments":{
            "server":"target", "database":"app", "sql":"SELECT pg_sleep(20)"
        }})),
    ));
    let request_id = request.request_id.to_string();
    let approved = crate::permissions_listener_liveness_real_db::eventually(
        "approved intent is durable before cancellation",
        || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM audit_call_intents WHERE request_id = $1 AND authorization_grants IS NOT NULL AND permissions_version IS NOT NULL)",
            )
            .bind(&request_id)
            .fetch_one(&pool)
            .await
            .unwrap()
        },
    );
    tokio::select! {
        response = &mut call => panic!("call completed before cancellation: {response:?}"),
        () = approved => {}
    }
    let expected: (Value, Value) = sqlx::query_as(
        "SELECT authorization_grants, permissions_version FROM audit_call_intents WHERE request_id = $1",
    )
    .bind(&request_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!expected.0.as_array().unwrap().is_empty());
    assert_eq!(expected.1["yaml"], config.permissions_revision);
    drop(call);
    tasks.drain(Duration::from_secs(10)).await.unwrap();
    let row = crate::common::audit::latest_audit(
        &pool,
        &identity.user_sub,
        "run_query",
        "approved call dropped mid-work",
    )
    .await;
    assert_eq!(row.outcome, "cancelled");
    assert_eq!(row.request_id, request_id);
    assert_eq!(row.authorization_grants, Some(expected.0));
    assert_eq!(row.permissions_version, Some(expected.1));
    delete_audit_calls(&pool, &identity.user_sub).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn committed_intent_recovers_approval_when_capture_is_empty() {
    use db_mcp_gateway::auth::{Identity, IdentityKind, SessionId};
    use db_mcp_gateway::tools::audit_dispatch::{
        AuditHeader, Outcome, RequestContext, audit_dispatch,
    };
    use serde_json::json;

    let pool = state_pool().await;
    let identity = Identity {
        session_id: SessionId::new(),
        user_sub: format!("durable-approval-{}", Uuid::new_v4().simple()),
        user_email: "durable-approval@example.invalid".into(),
        groups: vec![],
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    };
    let request = RequestContext {
        ip: None,
        agent_client: None,
        request_id: Uuid::new_v4(),
        upstream: Default::default(),
    };
    let request_id = request.request_id.to_string();
    let grants = json!([{"source":"dynamic", "grant_id":Uuid::new_v4()}]);
    let version = json!({"yaml":"v1:fixture", "dynamic":"v1:committed"});
    let sinks = crate::common::audit::DispatchSinks::new(&[]);
    let (committed, wait_for_commit) = tokio::sync::oneshot::channel();
    let work = async {
        sqlx::query(
            "INSERT INTO audit_call_intents \
             (request_id, user_sub, user_email, tool, server_name, database_name, db_type, access, \
              authorization_grants, permissions_version) \
             VALUES ($1, $2, $3, 'run_query', 'target', 'app', 'postgres', 'write', $4, $5)",
        )
        .bind(&request_id)
        .bind(&identity.user_sub)
        .bind(&identity.user_email)
        .bind(&grants)
        .bind(&version)
        .execute(&pool)
        .await
        .unwrap();
        // The approval is durable, but the work never publishes it to the capture.
        committed.send(()).unwrap();
        std::future::pending::<Outcome>().await
    };
    let mut call = Box::pin(audit_dispatch(
        json!(1),
        &identity,
        &request,
        AuditHeader::untargeted("run_query"),
        sinks.store(&pool),
        work,
    ));
    tokio::select! {
        response = &mut call => panic!("call completed before cancellation: {response:?}"),
        signal = tokio::time::timeout(Duration::from_secs(10), wait_for_commit) => {
            signal.expect("fixture intent committed in time").unwrap();
        }
    }
    drop(call);
    sinks.settle().await;

    let row = crate::common::audit::latest_audit(
        &pool,
        &identity.user_sub,
        "run_query",
        "cancelled after committing approval without capture",
    )
    .await;
    delete_audit_calls(&pool, &identity.user_sub).await;
    assert_eq!(row.outcome, "cancelled");
    assert_eq!(row.request_id, request_id);
    assert_eq!(row.authorization_grants, Some(grants));
    assert_eq!(row.permissions_version, Some(version));
    let write_note = format!("({})", audit::intent::WRITE_MAY_HAVE_COMMITTED);
    assert!(row.error_message.unwrap().ends_with(&write_note));
}

/// Read RFC 5425 frames until one carries `request_id`; its JSON body.
async fn body_for(reader: &mut BufReader<tokio::net::TcpStream>, request_id: &str) -> Value {
    loop {
        let mut len = Vec::new();
        reader
            .read_until(b' ', &mut len)
            .await
            .expect("frame length");
        let len: usize = std::str::from_utf8(&len[..len.len() - 1])
            .unwrap()
            .parse()
            .expect("numeric frame length");
        let mut message = vec![0; len];
        reader.read_exact(&mut message).await.expect("frame body");
        let message = String::from_utf8(message).unwrap();
        let body: Value = serde_json::from_str(&message[message.find('{').unwrap()..]).unwrap();
        if body["request_id"] == request_id {
            return body;
        }
    }
}

#[tokio::test]
#[serial_test::serial(world, state)]
async fn reaped_row_reaches_the_stream_sink() {
    for fenced in [false, true] {
        reaped_authorized_row_reaches_the_stream_sink(fenced).await;
    }
}

async fn reaped_authorized_row_reaches_the_stream_sink(fenced: bool) {
    let p = state_pool().await;
    let user = format!("reaper-stream-{}", Uuid::new_v4().simple());
    let orphan = Uuid::new_v4();
    audit::intent::record(
        &p,
        &CallIntent {
            request_id: orphan,
            user_sub: &user,
            user_email: "reaper-stream@example.com",
            tool: "run_query",
            server: "prod",
            database: "app",
            db_type: Some("postgres"),
            access: Access::ReadWrite,
            sql: Some("UPDATE t SET x = 1"),
            reason: Some("backfill"),
            upstream_actor: Some("alice@example.com"),
            upstream_run_id: Some("run-9"),
        },
    )
    .await
    .expect("intent written");
    let mut grants = serde_json::json!([{"source":"dynamic", "grant_id":Uuid::new_v4()}]);
    let mut version = serde_json::json!({"yaml":"v1:fixture", "dynamic":"v1:intent"});
    sqlx::query("UPDATE audit_call_intents SET authorization_grants = $2, permissions_version = $3 WHERE request_id = $1")
        .bind(orphan.to_string()).bind(&grants).bind(&version).execute(&p).await.unwrap();
    if fenced {
        grants = serde_json::json!([{"source":"dynamic", "grant_id":Uuid::new_v4()}]);
        version["phases"] = serde_json::json!([{"phase":"fence", "grants":grants}]);
        sqlx::query("INSERT INTO audit_fence_decisions (request_id, step, authorization_grants, permissions_version) VALUES ($1, 1, $2, $3)")
            .bind(orphan.to_string()).bind(&grants).bind(&version).execute(&p).await.unwrap();
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let sinks = StreamSinks::syslog("127.0.0.1".into(), port, SyslogTransport::Tcp);
    let tasks = DetachedTasks::new();

    let reaped = reaper::sweep(
        &p,
        Duration::ZERO,
        &mut ReapCursor::default(),
        &sinks,
        &tasks,
    )
    .await
    .expect("sweep runs");
    assert!(reaped.is_some_and(|n| n >= 1), "{reaped:?}");

    let (socket, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
        .await
        .expect("sink connected")
        .unwrap();
    let mut reader = BufReader::new(socket);
    let body = tokio::time::timeout(
        Duration::from_secs(5),
        body_for(&mut reader, &orphan.to_string()),
    )
    .await
    .expect("reaped row streamed");

    let durable = calls_for_request(&p, &orphan.to_string()).await;
    assert_eq!(durable.len(), 1, "{durable:?}");
    let authorization: (Value, Value) = sqlx::query_as(
        "SELECT authorization_grants, permissions_version FROM audit_calls WHERE request_id = $1",
    )
    .bind(orphan.to_string())
    .fetch_one(&p)
    .await
    .unwrap();
    assert_eq!(authorization, (grants.clone(), version.clone()));
    assert_eq!(body["outcome"], "abandoned");
    assert_eq!(body["authorization_grants"], grants);
    assert_eq!(body["permissions_version"], version);
    assert_eq!(body["user_sub"], user.as_str());
    assert_eq!(body["sql"], "UPDATE t SET x = 1");
    assert_eq!(body["reason"], "backfill");
    assert_eq!(body["upstream_actor"], "alice@example.com");
    assert_eq!(body["upstream_run_id"], "run-9");
    assert_eq!(
        body["error_message"].as_str(),
        durable[0].1.as_deref(),
        "streamed row is the durable row"
    );
    let durable_id: Uuid = sqlx::query_scalar("SELECT id FROM audit_calls WHERE request_id = $1")
        .bind(orphan.to_string())
        .fetch_one(&p)
        .await
        .unwrap();
    assert_eq!(body["id"], durable_id.to_string());

    delete_audit_calls(&p, &user).await;
}
