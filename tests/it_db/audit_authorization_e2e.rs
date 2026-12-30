use std::sync::Arc;
use std::time::Duration;

use db_mcp_gateway::authz::PermissionsCache;
use db_mcp_gateway::state::permissions::{
    GrantAction, GrantTarget, PermissionsChange, PermissionsSeed,
};
use serde_json::{Value, json};

use crate::common::gateway::{bind, config_file, serve, spawn_logged_in};
use crate::common::idp::MockUser;

const YAML: &str = r#"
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
      - server: target
        database: app
        action: query_read
"#;

#[tokio::test]
#[serial_test::parallel(world)]
async fn reason_patterns_refuse_before_connecting_and_audit_the_decision() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::{TcpListener, TcpStream};

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = connects.clone();
    let proxy = tokio::spawn(async move {
        let mut forwards = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (mut client, _) = accepted.unwrap();
                    count.fetch_add(1, Ordering::Relaxed);
                    forwards.spawn(async move {
                        let mut target = TcpStream::connect((
                            "127.0.0.1", crate::common::pg_target::target_port(),
                        )).await.unwrap();
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                    });
                }
                _ = forwards.join_next(), if !forwards.is_empty() => {}
            }
        }
    });
    let yaml = YAML
        .replace("localhost", "127.0.0.1")
        .replace("__TARGET_PORT__", &port.to_string())
        + r"        constraints: { reason_pattern: '^INC-[0-9]+' }
      - { server: target, database: '*', action: query_read, constraints: { reason_pattern: 'approved$' } }
      - { server: target, database: app, action: query_read }
      - { server: target, database: app, action: history_read, constraints: { reason_pattern: '^HISTORY$' } }
";
    let revision = config_file(&yaml).permissions_revision;
    let gateway = spawn_logged_in(
        &yaml,
        MockUser {
            sub: format!("reason-policy-{}", uuid::Uuid::new_v4()),
            email: "reason-policy@example.invalid".into(),
            groups: vec!["engineers".into()],
        },
    )
    .await;
    let client = reqwest::Client::new();
    let call = |reason: &str| {
        client
            .post(format!("{}/mcp", gateway.url))
            .bearer_auth(&gateway.bearer)
            .json(&json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":"run_query", "arguments":{
                "server":"target", "database":"app", "sql":"SELECT 1", "reason":reason
            }}}))
            .send()
    };
    for reason in ["INC-42 pending", "JOB-42 approved"] {
        let reply: Value = call(reason).await.unwrap().json().await.unwrap();
        assert_eq!(reply["result"]["isError"], true, "{reply}");
        let text = reply["result"]["content"][0]["text"].as_str().unwrap();
        let refusal: Value = serde_json::from_str(text).unwrap();
        assert_eq!(refusal["code"], "reason_required");
        let hint = refusal["hint"].as_str().unwrap();
        assert!(hint.contains("INC-") && hint.contains("approved$") && !hint.contains("HISTORY"));
        assert!(!text.contains(reason));
        let request_id = refusal["request_id"].as_str().unwrap();
        let rows: Vec<(String, Option<Value>, Option<Value>)> = sqlx::query_as(
        "SELECT outcome, authorization_grants, permissions_version FROM audit_calls WHERE request_id = $1",
    ).bind(request_id).fetch_all(&gateway.state_db).await.unwrap();
        assert_eq!(rows, vec![("reason_required".to_owned(), None, None)]);
        let intents: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_call_intents WHERE request_id = $1")
                .bind(request_id)
                .fetch_one(&gateway.state_db)
                .await
                .unwrap();
        assert_eq!(intents, 0);
        assert_eq!(connects.load(Ordering::Relaxed), 0);
    }

    let reply: Value = call("INC-42 approved").await.unwrap().json().await.unwrap();
    assert_eq!(reply["result"]["isError"], false, "{reply}");
    assert!(connects.load(Ordering::Relaxed) > 0);
    let row = crate::common::audit::latest_audit(
        &gateway.state_db,
        &gateway.user_sub,
        "run_query",
        "accepted reason",
    )
    .await;
    assert_eq!(row.outcome, "success");
    let grants = row.authorization_grants.unwrap();
    let mut positions: Vec<_> = grants
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["position"].as_u64().unwrap())
        .collect();
    positions.sort_unstable();
    assert_eq!(positions, [0, 1, 2]);
    assert_eq!(row.permissions_version.unwrap()["yaml"], revision);
    proxy.abort();
    let _ = proxy.await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn discovery_audit_records_the_yaml_grant() {
    let yaml = crate::common::pg_target::config_yaml(YAML);
    let yaml_revision = config_file(&yaml).permissions_revision;
    let sub = format!("audit-policy-{}", uuid::Uuid::new_v4());
    let gateway = spawn_logged_in(
        &yaml,
        MockUser {
            sub: sub.clone(),
            email: "audit-policy@example.invalid".into(),
            groups: vec!["engineers".into()],
        },
    )
    .await;
    let checks: Vec<(String, bool)> = sqlx::query_as(
        "SELECT conrelid::regclass::text, convalidated FROM pg_constraint \
         WHERE conrelid IN ('audit_calls'::regclass, 'audit_call_intents'::regclass) \
         AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%authorization_grants%' \
         ORDER BY conrelid::regclass::text",
    )
    .fetch_all(&gateway.state_db)
    .await
    .unwrap();
    assert_eq!(
        checks,
        vec![
            ("audit_call_intents".into(), false),
            ("audit_calls".into(), false)
        ],
        "new provenance checks must not scan existing audit tables during migration"
    );
    for tool in ["list_databases", "list_servers", "whoami"] {
        let reply: Value = reqwest::Client::new()
            .post(format!("{}/mcp", gateway.url))
            .bearer_auth(&gateway.bearer)
            .json(&json!({"jsonrpc":"2.0", "id":1, "method":"tools/call",
                "params":{"name":tool, "arguments":{}}}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(reply["result"]["isError"], false, "{tool}: {reply}");
        let row =
            crate::common::audit::latest_audit(&gateway.state_db, &sub, tool, "discovery").await;
        assert_eq!(row.outcome, "success");
        assert_eq!(
            row.authorization_grants,
            Some(json!([{
                "source":"yaml", "subject_kind":"group", "subject_name":"engineers",
                "server":"target", "database":"app", "action":"query_read",
                "block":0, "position":0
            }])),
            "{tool} records each contributing grant exactly once"
        );
        assert_eq!(row.permissions_version.unwrap()["yaml"], yaml_revision);
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn postgres_permissions_change_before_completion() {
    use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
    let pool = crate::common::env::state_pool().await;
    historical_decision(PgPermissionsRepo::new(pool.clone()), pool).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_permissions_change_before_completion() {
    use db_mcp_gateway::state::permissions::mysql::MysqlPermissionsRepo;
    let mysql = crate::common::env::mysql_pool().await;
    historical_decision(
        MysqlPermissionsRepo::new(mysql),
        crate::common::env::state_pool().await,
    )
    .await;
}

async fn historical_decision<R: PermissionsSeed + 'static>(repo: R, pool: sqlx::PgPool) {
    let user = MockUser {
        sub: format!("audit-snapshot-{}", uuid::Uuid::new_v4()),
        email: "audit-snapshot@example.invalid".into(),
        groups: vec!["engineers".into()],
    };
    let sub = user.sub.clone();
    let row = repo.upsert_user(&sub, &user.email, &[]).await.unwrap();
    let target = || GrantTarget::Wildcard {
        server: "target".into(),
    };
    let old = repo
        .create_grant(
            row.id,
            target(),
            GrantAction::QueryRead,
            json!({"row_limit": 5}),
        )
        .await
        .unwrap();
    let yaml = crate::common::pg_target::config_yaml(YAML);
    let config = config_file(&yaml);
    let yaml_revision = config.permissions_revision.clone();
    let repo = Arc::new(repo);
    let cache = PermissionsCache::new(repo.clone(), Duration::from_secs(60));
    use db_mcp_gateway::auth::oauth::AuthFacade;
    use db_mcp_gateway::auth::{AuthConfig, OidcClient, SessionStore, jwt};
    use db_mcp_gateway::transport::{self, AppState};
    let auth_config = AuthConfig {
        issuer: "http://idp.invalid".into(),
        client_id: "audit-test".into(),
        ..AuthConfig::default()
    };
    let ttl = Duration::from_secs(600);
    let sessions = SessionStore::new(pool.clone());
    let session = sessions
        .create(&sub, &user.email, &user.groups, ttl, None)
        .await
        .unwrap();
    let bearer = jwt::issue(&auth_config.session_signing_key, session.id, &sub, ttl).unwrap();
    let auth = AuthFacade {
        jwt: jwt::SessionJwt::new(&auth_config.session_signing_key),
        config: Arc::new(auth_config.clone()),
        oidc: OidcClient::new(auth_config).unwrap(),
        sessions,
        flows: Default::default(),
        codes: Default::default(),
        refresh: Default::default(),
        service_tokens: Default::default(),
    };
    let mut state = AppState::for_tests(config, pool.clone(), auth);
    state.mcp.permissions_cache = cache.clone();
    let active_config = state.mcp.config.clone();
    let (listener, addr) = bind().await;
    serve(
        listener,
        transport::router(&Default::default(), state).unwrap(),
    );
    let url = format!("http://{addr}/mcp");
    let call =
        |sql: String| {
            let request = reqwest::Client::new().post(&url).bearer_auth(&bearer).json(&json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{
                "name":"run_query", "arguments":{"server":"target", "database":"app", "sql":sql}
            }
        }));
            async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
        };
    let target_db = sqlx::PgPool::connect(&crate::common::env::target_db_url())
        .await
        .unwrap();
    let mut lock = target_db.begin().await.unwrap();
    let table = format!("audit_snapshot_{}", uuid::Uuid::new_v4().simple());
    let create = format!("CREATE TABLE {table} (n int)");
    sqlx::query(sqlx::AssertSqlSafe(create))
        .execute(&target_db)
        .await
        .unwrap();
    let hold = format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE");
    sqlx::query(sqlx::AssertSqlSafe(hold))
        .execute(&mut *lock)
        .await
        .unwrap();
    let statement = format!("SELECT n FROM {table}");
    let first = tokio::spawn(call(statement.clone()));
    crate::permissions_listener_liveness_real_db::eventually(
        "old decision intent is durable",
        || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM audit_call_intents WHERE user_sub = $1 AND sql = $2)",
            )
            .bind(&sub)
            .bind(&statement)
            .fetch_one(&pool)
            .await
            .unwrap()
        },
    )
    .await;
    assert!(!first.is_finished());
    let intent = sqlx::query_as::<_, (Value, Value)>("SELECT authorization_grants, permissions_version FROM audit_call_intents WHERE user_sub = $1 AND sql = $2")
        .bind(&sub).bind(&statement).fetch_one(&pool).await.unwrap();
    assert!(
        intent
            .0
            .as_array()
            .unwrap()
            .contains(&json!({"source":"dynamic", "grant_id":old.id}))
    );
    assert_eq!(
        intent.0[0],
        json!({"source":"yaml", "subject_kind":"group", "subject_name":"engineers", "server":"target", "database":"app", "action":"query_read", "block":0, "position":0})
    );
    assert_eq!(intent.1["yaml"], yaml_revision);
    assert!(intent.1["dynamic"].as_str().unwrap().starts_with("v1:"));
    assert!(repo.revoke_grant(old.id).await.unwrap());
    let new = repo
        .create_grant(
            row.id,
            target(),
            GrantAction::QueryRead,
            json!({"row_limit": 3}),
        )
        .await
        .unwrap();
    cache.apply(&PermissionsChange::User(sub.clone())).await;
    let next_config = config_file(&yaml.replace(
        "action: query_read",
        "action: query_read\n        constraints: {row_limit: 2}",
    ));
    let next_yaml_revision = next_config.permissions_revision.clone();
    assert_ne!(next_yaml_revision, yaml_revision);
    active_config.store(Arc::new(next_config));
    lock.commit().await.unwrap();
    assert_eq!(first.await.unwrap()["result"]["isError"], false);
    let saved = crate::common::audit::latest_audit(&pool, &sub, "run_query", "old snapshot").await;
    assert_eq!(
        (
            saved.authorization_grants.unwrap(),
            saved.permissions_version.unwrap()
        ),
        intent
    );
    assert_eq!(call("SELECT 1".into()).await["result"]["isError"], false);
    let saved = crate::common::audit::latest_audit(&pool, &sub, "run_query", "new snapshot").await;
    assert_eq!(
        saved.authorization_grants.unwrap()[1]["grant_id"],
        json!(new.id)
    );
    let version = saved.permissions_version.unwrap();
    assert_eq!(version["yaml"], next_yaml_revision);
    assert_ne!(version["dynamic"], intent.1["dynamic"]);
    assert_eq!(
        call("SELECT * FROM no_such_audit_snapshot_relation".into()).await["result"]["isError"],
        true
    );
    let failure =
        crate::common::audit::latest_audit(&pool, &sub, "run_query", "target failure").await;
    assert_eq!(
        failure.authorization_grants.unwrap()[1]["grant_id"],
        json!(new.id)
    );
    let table_drop = format!("DROP TABLE {table}");
    sqlx::query(sqlx::AssertSqlSafe(table_drop))
        .execute(&target_db)
        .await
        .unwrap();
    repo.revoke_grant(new.id).await.unwrap();
    repo.soft_delete_user(row.id).await.unwrap();
}
