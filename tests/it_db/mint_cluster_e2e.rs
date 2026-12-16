//! `mint_kube_token`, `mint_secret`, `release_mints` and the sweep against a
//! stub cluster that remembers its Secrets. The minted value appears once, in
//! the answer, and in no row and no log line.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use db_mcp_gateway::config::ConfigFile;
use db_mcp_gateway::mint::sweep::Sweep;
use serde_json::{Value, json};
use tracing_subscriber::layer::SubscriberExt;

use crate::common::agent::{AgentGateway, boot};
use crate::common::audit::{DispatchSinks, latest_audit};
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, GATEWAY_TOKEN, Seen, status};
use crate::common::log_capture::BufWriter;

const RUN: Option<&str> = Some("run-1");
const MINTED: &str = "minted-kube-token-canary";
const GRANT: &str = "      - { server: k, action: mint, scope: { namespaces: [web] } }\n";
const SECRETS: &str = "/api/v1/namespaces/web/secrets";

type Store = Arc<Mutex<BTreeMap<String, Value>>>;

/// Secrets by name; a token is issued only for a bound Secret that exists.
fn cluster(store: &Store, seen: &Seen) -> (u16, Value) {
    let mut secrets = store.lock().unwrap();
    if seen.method == "DELETE" && secrets.contains_key("undeletable") {
        return status(403, "no");
    }
    let account = seen
        .path
        .strip_prefix("/api/v1/namespaces/web/serviceaccounts/");
    if let Some(account) = account {
        let spec = &seen.body["spec"];
        let bound = spec["boundObjectRef"]["name"].as_str().unwrap_or_default();
        if !secrets.contains_key(bound) || spec["expirationSeconds"] != 600 {
            return status(422, "not bound");
        }
        let life = if account == "eternal/token" {
            86_400
        } else {
            600
        };
        let until = (chrono::Utc::now() + chrono::Duration::seconds(life)).to_rfc3339();
        return (
            201,
            json!({ "status": { "token": MINTED, "expirationTimestamp": until } }),
        );
    }
    let Some(rest) = seen.path.strip_prefix(SECRETS) else {
        return (404, json!({}));
    };
    let name = rest.trim_start_matches('/').to_owned();
    match (seen.method.as_str(), secrets.contains_key(&name)) {
        ("POST", _) => {
            let mut secret = seen.body.clone();
            let name = secret["metadata"]["name"].as_str().unwrap().to_owned();
            secret["metadata"]["uid"] = "uid-1".into();
            secret["metadata"]["resourceVersion"] = "5".into();
            secrets.insert(name, secret.clone());
            (201, secret)
        }
        (_, false) => status(404, "no such secret"),
        ("GET", true) => (200, secrets[&name].clone()),
        ("DELETE", true) => {
            secrets.remove(&name);
            (200, json!({}))
        }
        (_, true) => {
            let patch = seen.body["data"].as_object().unwrap().clone();
            let secret = secrets.get_mut(&name).unwrap();
            secret["data"].as_object_mut().unwrap().extend(patch);
            (200, secret.clone())
        }
    }
}

/// One pass of the sweep, as another replica of the gateway would run it.
async fn sweep_once(pool: &sqlx::PgPool, config: &ConfigFile) -> Result<u64, sqlx::Error> {
    let sinks = DispatchSinks::new(&[]);
    let sweep = Sweep {
        pool,
        config,
        sinks: &sinks.sinks,
        tasks: &sinks.tasks,
    };
    sweep.run_once().await
}

async fn booted() -> (ClusterStub, Store, AgentGateway) {
    let store = Store::default();
    let behind = Arc::clone(&store);
    let stub = ClusterStub::spawn(move |seen| cluster(&behind, seen)).await;
    let lists = ["mint_service_accounts: [{ namespace: web, name: reader }, \
                  { namespace: web, name: eternal }]"];
    let agent = boot(&stub.server_yaml("k", &lists), GRANT).await;
    (stub, store, agent)
}

fn token() -> Value {
    json!({ "server": "k", "namespace": "web", "service_account": "reader",
            "ttl_seconds": 600, "reason": "deploy" })
}

fn secret(name: &str, key: &str) -> Value {
    json!({ "server": "k", "namespace": "web", "secret": name, "key": key })
}

/// Log lines of this test, at every level.
fn capture() -> (BufWriter, tracing::subscriber::DefaultGuard) {
    let logs = BufWriter::default();
    let layer = tracing_subscriber::fmt::layer().with_writer(logs.clone());
    let filter = tracing_subscriber::EnvFilter::new("trace");
    let subscriber = tracing_subscriber::registry().with(filter).with(layer);
    (logs, tracing::subscriber::set_default(subscriber))
}

async fn clean(agent: &AgentGateway) {
    sqlx::query("DELETE FROM minted_credentials WHERE user_sub = $1")
        .bind(&agent.subject)
        .execute(&agent.gw.state_db)
        .await
        .unwrap();
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_minted_token_is_shown_once_and_recorded_nowhere() {
    let (logs, _guard) = capture();
    let (_stub, store, agent) = booted().await;
    let (code, body) = agent.call(RUN, "mint_kube_token", token()).await;
    assert_eq!(code, "ok", "{body}");
    assert_eq!(body["token"], MINTED);
    assert_eq!(store.lock().unwrap().len(), 1, "one bound Secret");

    let row = latest_audit(
        &agent.gw.state_db,
        &agent.subject,
        "mint_kube_token",
        "mint",
    )
    .await;
    let what = row.sql.as_deref().unwrap();
    assert!(
        what.starts_with("mint kube_token subject=reader scope=web expires=20"),
        "{what}"
    );
    agent.call(RUN, "release_mints", json!({})).await;

    let stored = agent.stored_text().await;
    assert!(
        stored.contains("reader"),
        "the rows are there to be searched"
    );
    let logs = logs.contents();
    assert!(
        logs.contains("mint_kube_token"),
        "the log is there to be searched"
    );
    for value in [MINTED, GATEWAY_TOKEN] {
        assert!(!stored.contains(value), "{value} in a row");
        assert!(!logs.contains(value), "{value} in a log line");
    }
    clean(&agent).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_run_releases_its_own_tokens_only() {
    let (stub, store, agent) = booted().await;
    for run in ["run-1", "run-2"] {
        let (code, body) = agent.call(Some(run), "mint_kube_token", token()).await;
        assert_eq!(code, "ok", "{body}");
    }
    // Another account of the same gateway, claiming the first one's run id.
    let lists = ["mint_service_accounts: [{ namespace: web, name: reader }]"];
    let other = boot(&stub.server_yaml("k", &lists), GRANT).await;
    let (code, body) = other.call(RUN, "release_mints", json!({})).await;
    assert_eq!(
        (code.as_str(), &body["released"]),
        ("ok", &json!([])),
        "{body}"
    );
    assert_eq!(store.lock().unwrap().len(), 2);
    // A run id is no argument.
    let (code, _) = agent
        .call(RUN, "release_mints", json!({ "run_id": "run-2" }))
        .await;
    assert_eq!(code, "invalid_arguments");

    let (code, body) = agent.call(RUN, "release_mints", json!({})).await;
    assert_eq!(code, "ok", "{body}");
    assert_eq!(body["released"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(store.lock().unwrap().len(), 1, "run-2 keeps its token");
    let (_, body) = agent.call(RUN, "release_mints", json!({})).await;
    assert_eq!(body["released"], json!([]), "released once");
    clean(&agent).await;
    clean(&other).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_secret_is_minted_by_fingerprint_and_never_replaced() {
    let (logs, _guard) = capture();
    let (stub, store, agent) = booted().await;
    let (code, body) = agent
        .call(RUN, "mint_secret", secret("app", "session-key"))
        .await;
    assert_eq!(code, "ok", "{body}");
    let (code, _) = agent
        .call(RUN, "mint_secret", secret("app", "other-key"))
        .await;
    assert_eq!(code, "ok");

    let written = store.lock().unwrap()["app"].clone();
    let encoded = written["data"]["session-key"].as_str().unwrap().to_owned();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&encoded)
        .unwrap();
    let value = String::from_utf8(decoded).unwrap();
    assert_eq!(value.len(), 64);
    assert!(
        body["fingerprint"].as_str().unwrap().starts_with("sha256:"),
        "{body}"
    );

    let writes = stub.writes().len();
    let (code, refusal) = agent
        .call(RUN, "mint_secret", secret("app", "session-key"))
        .await;
    assert_eq!(code, "conflict", "{refusal}");
    assert_eq!(stub.writes().len(), writes, "an existing key was written");

    // Releasing a run leaves what it wrote.
    agent.call(RUN, "release_mints", json!({})).await;
    assert!(store.lock().unwrap().contains_key("app"));
    let everywhere = format!(
        "{body}{refusal}{}{}",
        agent.stored_text().await,
        logs.contents()
    );
    assert!(!everywhere.contains(&value) && !everywhere.contains(&encoded));
    clean(&agent).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_secret_of_another_owner_is_not_written() {
    let (stub, store, agent) = booted().await;
    let typed = |kind: &str| json!({ "type": kind, "metadata": {}, "data": {} });
    store.lock().unwrap().extend([
        ("tls".to_string(), typed("kubernetes.io/tls")),
        (
            "sa".to_string(),
            typed("kubernetes.io/service-account-token"),
        ),
    ]);
    for (name, key, expected) in [
        ("tls", "k", "unsafe_operation"),
        ("sa", "token2", "unsafe_operation"),
        ("dbmcp-mint-1", "k", "invalid_arguments"),
        ("../other/secrets/x", "k", "invalid_arguments"),
        ("app", "a/b", "invalid_arguments"),
    ] {
        let (code, body) = agent.call(RUN, "mint_secret", secret(name, key)).await;
        assert_eq!(code, expected, "{name}: {body}");
    }
    let mut elsewhere = secret("app", "k");
    elsewhere["namespace"] = "other".into();
    assert_eq!(
        agent.call(RUN, "mint_secret", elsewhere).await.0,
        "forbidden"
    );
    assert!(stub.writes().is_empty());
    clean(&agent).await;
}

/// A refused token leaves no Secret behind and hands out nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_failed_mint_cleans_up_after_itself() {
    let (_stub, store, agent) = booted().await;
    let mut args = token();
    args["ttl_seconds"] = json!(700); // the stub refuses any but 600
    let (code, body) = agent.call(RUN, "mint_kube_token", args.clone()).await;
    assert_eq!(
        (code.as_str(), &body["write"]),
        ("invalid_arguments", &Value::Null),
        "{body}"
    );
    assert!(store.lock().unwrap().is_empty());
    args["ttl_seconds"] = json!(3601);
    assert_eq!(
        agent.call(RUN, "mint_kube_token", args).await.0,
        "invalid_arguments"
    );
    clean(&agent).await;
}

/// What a gateway that stopped left behind is ended by the next one's sweep,
/// from the state DB alone; what is still valid is not.
#[tokio::test]
#[serial_test::serial(world)]
async fn the_sweep_ends_overdue_tokens_and_no_others() {
    let (stub, store, agent) = booted().await;
    for _ in 0..2 {
        agent.call(RUN, "mint_kube_token", token()).await;
    }
    let pool = &agent.gw.state_db;
    let overdue: String = sqlx::query_scalar(
        "UPDATE minted_credentials SET expires_at = now() - interval '1 s' WHERE id = \
         (SELECT id FROM minted_credentials WHERE user_sub = $1 LIMIT 1) RETURNING handle",
    )
    .bind(&agent.subject)
    .fetch_one(pool)
    .await
    .unwrap();
    let lists = ["mint_service_accounts: []"];
    let yaml = format!("servers:\n{}", stub.server_yaml("k", &lists));
    let config = ConfigFile::from_yaml_str(&yaml).unwrap();
    sweep_once(pool, &config).await.unwrap();
    let left: Vec<String> = store.lock().unwrap().keys().cloned().collect();
    assert_eq!(left.len(), 1);
    assert_ne!(left[0], overdue);
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM minted_credentials WHERE user_sub = $1 AND released_at IS NULL",
    )
    .bind(&agent.subject)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(live, 1);
    clean(&agent).await;
}

async fn expire(agent: &AgentGateway) {
    sqlx::query(
        "UPDATE minted_credentials SET expires_at = now() - interval '2 min' WHERE user_sub = $1",
    )
    .bind(&agent.subject)
    .execute(&agent.gw.state_db)
    .await
    .unwrap();
}

async fn live(agent: &AgentGateway) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM minted_credentials WHERE user_sub = $1 AND released_at IS NULL",
    )
    .bind(&agent.subject)
    .fetch_one(&agent.gw.state_db)
    .await
    .unwrap()
}

fn config_of(servers: &[String]) -> ConfigFile {
    ConfigFile::from_yaml_str(&format!("servers:\n{}", servers.concat())).unwrap()
}

/// The API server set another expiry than asked: nobody gets that token.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_token_that_outlives_the_request_is_ended_not_handed_out() {
    let (_stub, store, agent) = booted().await;
    let mut args = token();
    args["service_account"] = "eternal".into();
    let (code, body) = agent.call(RUN, "mint_kube_token", args).await;
    assert_eq!(code, "unsafe_operation", "{body}");
    assert!(!body.to_string().contains(MINTED));
    assert!(
        store.lock().unwrap().is_empty(),
        "its Secret is still there"
    );
    clean(&agent).await;
}

/// The client left before the gateway confirmed, so nobody has the value.
#[tokio::test]
#[serial_test::serial(world)]
async fn an_unconfirmed_mint_does_not_fail_a_release() {
    let (stub, store, agent) = booted().await;
    agent.call(RUN, "mint_kube_token", token()).await;
    let pool = &agent.gw.state_db;
    sqlx::query("UPDATE minted_credentials SET issued_at = NULL WHERE user_sub = $1")
        .bind(&agent.subject)
        .execute(pool)
        .await
        .unwrap();
    let (code, body) = agent.call(RUN, "release_mints", json!({})).await;
    assert_eq!(code, "ok", "{body}");
    assert_eq!(body["released"][0]["ended"], true, "{body}");
    assert!(store.lock().unwrap().is_empty());
    // The issuer may still act on that mint for a while; afterwards the sweep
    // looks once more and settles the row.
    sqlx::query("UPDATE minted_credentials SET settles_at = now() WHERE user_sub = $1")
        .bind(&agent.subject)
        .execute(pool)
        .await
        .unwrap();
    sweep_once(pool, &config_of(&[stub.server_yaml("k", &[])]))
        .await
        .unwrap();
    assert_eq!(live(&agent).await, 0);
    clean(&agent).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_release_that_fails_names_what_is_left() {
    let (_stub, store, agent) = booted().await;
    agent.call(RUN, "mint_kube_token", token()).await;
    store
        .lock()
        .unwrap()
        .insert("undeletable".into(), json!({}));
    let (code, body) = agent.call(RUN, "release_mints", json!({})).await;
    assert_eq!(code, "unavailable", "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("kube_token k/web (reader)"), "{message}");
    clean(&agent).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_run_holds_ten_live_credentials_and_ends_four_at_a_time() {
    let (stub, store, agent) = booted().await;
    for n in 0..10 {
        let (code, body) = agent.call(RUN, "mint_kube_token", token()).await;
        assert_eq!(code, "ok", "{n}: {body}");
    }
    let before = stub.writes().len();
    let (code, body) = agent.call(RUN, "mint_kube_token", token()).await;
    let sent = stub.writes().len() - before;
    let (other, _) = agent.call(Some("run-2"), "mint_kube_token", token()).await;
    stub.slow_deletes(100);
    let (released, _) = agent.call(RUN, "release_mints", json!({})).await;
    assert_eq!((code.as_str(), sent), ("conflict", 0), "{body}");
    assert_eq!(
        (other.as_str(), released.as_str()),
        ("ok", "ok"),
        "another run has its own"
    );
    assert_eq!(store.lock().unwrap().len(), 1);
    assert!(
        stub.most_deletes_at_once() <= 4,
        "{}",
        stub.most_deletes_at_once()
    );
    assert_eq!(
        agent.call(RUN, "mint_kube_token", token()).await.0,
        "ok",
        "released ones count no more"
    );
    clean(&agent).await;
}

/// A change nobody asked for in a request is still somebody's: the sweep's
/// own identity, with the run the credential was for.
#[tokio::test]
#[serial_test::serial(world)]
async fn the_sweep_audits_before_it_ends_anything() {
    let (stub, store, agent) = booted().await;
    agent.call(RUN, "mint_kube_token", token()).await;
    expire(&agent).await;
    let pool = &agent.gw.state_db;
    let handle = store.lock().unwrap().keys().next().unwrap().clone();
    let config = config_of(&[stub.server_yaml("k", &[])]);

    for sql in [
        "CREATE FUNCTION refuse_sweep() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'intent refused by test'; END $$",
        "CREATE TRIGGER refuse_sweep BEFORE INSERT ON audit_call_intents FOR EACH ROW \
         WHEN (NEW.user_sub LIKE 'dbmcp-system:%') EXECUTE FUNCTION refuse_sweep()",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    let _ = sweep_once(pool, &config).await;
    let unaudited = store.lock().unwrap().is_empty();
    for sql in [
        "DROP TRIGGER refuse_sweep ON audit_call_intents",
        "DROP FUNCTION refuse_sweep()",
        "UPDATE minted_credentials SET retry_at = NULL WHERE released_at IS NULL",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    assert!(!unaudited, "ended without an intent row");

    sweep_once(pool, &config).await.unwrap();
    assert!(store.lock().unwrap().is_empty());
    type Row = (String, String, String, String, String, i64);
    let (sub, outcome, server, scope, run, intents): Row = sqlx::query_as(
        "SELECT c.user_sub, c.outcome, c.server_name, c.database_name, c.upstream_run_id, \
         (SELECT count(*) FROM audit_call_intents i WHERE i.request_id = c.request_id) \
         FROM audit_calls c WHERE c.tool = 'mint_sweep' AND strpos(c.sql, $1) > 0 \
         AND strpos(c.sql, $2) > 0",
    )
    .bind(&handle)
    .bind(&agent.subject)
    .fetch_one(pool)
    .await
    .expect("one audit row for the release");
    assert_eq!(
        (
            sub.as_str(),
            outcome.as_str(),
            server.as_str(),
            scope.as_str(),
            run.as_str(),
            intents
        ),
        ("dbmcp-system:mint-sweep", "success", "k", "web", "run-1", 1)
    );
    clean(&agent).await;
}

/// A server that accepts connections and never answers.
#[tokio::test]
#[serial_test::serial(world)]
async fn one_dead_target_does_not_delay_the_others() {
    let (stub, store, agent) = booted().await;
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    for _ in 0..4 {
        agent.call(RUN, "mint_kube_token", token()).await;
    }
    expire(&agent).await;
    let pool = agent.gw.state_db.clone();
    // Three of them belong to the dead one, and were due first.
    sqlx::query(
        "UPDATE minted_credentials SET server_name = 'dead', \
         expires_at = now() - interval '1 h' WHERE id IN \
         (SELECT id FROM minted_credentials WHERE user_sub = $1 LIMIT 3)",
    )
    .bind(&agent.subject)
    .execute(&pool)
    .await
    .unwrap();
    let dead = stub.server_yaml("dead", &[]).replace(
        &format!("port: {}", stub.addr.port()),
        &format!("port: {}", silent.local_addr().unwrap().port()),
    );
    let config = config_of(&[dead, stub.server_yaml("k", &[])]);
    let pass = sweep_once(&pool, &config);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(4), pass).await;
    assert_eq!(
        store.lock().unwrap().len(),
        3,
        "the live server had to wait"
    );
    clean(&agent).await;
}

/// `(outcome, error_message)` of the sweep's latest release for this account.
async fn last_sweep(agent: &AgentGateway) -> (String, String) {
    sqlx::query_as(
        "SELECT outcome, coalesce(error_message, '') FROM audit_calls \
         WHERE tool = 'mint_sweep' AND strpos(sql, $1) > 0 ORDER BY occurred_at DESC LIMIT 1",
    )
    .bind(&agent.subject)
    .fetch_one(&agent.gw.state_db)
    .await
    .unwrap()
}

/// "Not there" proves nothing on another cluster, until the token's own expiry
/// has ended it. The same once the server left the config.
#[tokio::test]
#[serial_test::serial(world)]
async fn a_cluster_pointed_elsewhere_holds_a_credential_until_its_expiry_only() {
    let (other, _, _other_agent) = booted().await;
    for (server, reason) in [
        ("k", "another cluster"),
        ("elsewhere", "no longer configured"),
    ] {
        let (_stub, store, agent) = booted().await;
        agent.call(RUN, "mint_kube_token", token()).await;
        let pool = &agent.gw.state_db;
        let config = config_of(&[other.server_yaml(server, &[])]);
        sqlx::query(
            "UPDATE minted_credentials SET release_requested_at = now() WHERE user_sub = $1",
        )
        .bind(&agent.subject)
        .execute(pool)
        .await
        .unwrap();
        sweep_once(pool, &config).await.unwrap();
        assert_eq!(live(&agent).await, 1, "{server}: it may still be in use");
        assert_ne!(last_sweep(&agent).await.0, "success");

        expire(&agent).await;
        due_again(&agent).await;
        sweep_once(pool, &config).await.unwrap();
        assert_eq!(live(&agent).await, 0, "{server}: nothing is left to end");
        let (outcome, note) = last_sweep(&agent).await;
        assert_eq!(outcome, "success");
        assert!(note.contains("expired") && note.contains(reason), "{note}");
        assert_eq!(
            store.lock().unwrap().len(),
            1,
            "the old cluster was not asked"
        );
        clean(&agent).await;
    }
}

async fn due_again(agent: &AgentGateway) {
    sqlx::query("UPDATE minted_credentials SET retry_at = NULL WHERE user_sub = $1")
        .bind(&agent.subject)
        .execute(&agent.gw.state_db)
        .await
        .unwrap();
}

/// 100 more rows like the one this account has, expiring `life` from now.
async fn hold_100_more(agent: &AgentGateway, run: &str, life: &str) {
    sqlx::query(
        "INSERT INTO minted_credentials SELECT r.* FROM minted_credentials m, \
         generate_series(1, 100) n, jsonb_populate_record(m, jsonb_build_object( \
           'id', gen_random_uuid(), 'handle', m.handle || n, 'run_id', $2, \
           'expires_at', now() + $3::interval)) r WHERE m.user_sub = $1",
    )
    .bind(&agent.subject)
    .bind(run)
    .bind(life)
    .execute(&agent.gw.state_db)
    .await
    .unwrap();
}

/// Residue nobody can end must not keep an account from working.
#[tokio::test]
#[serial_test::serial(world)]
async fn only_unexpired_credentials_count_against_the_caps() {
    let (_stub, _store, agent) = booted().await;
    agent.call(RUN, "mint_kube_token", token()).await;
    hold_100_more(&agent, "run-1", "-1 hour").await;
    let (code, body) = agent.call(RUN, "mint_kube_token", token()).await;
    assert_eq!(code, "ok", "{body}");

    clean(&agent).await;
    agent.call(RUN, "mint_kube_token", token()).await;
    hold_100_more(&agent, "run-0", "1 hour").await;
    let (code, body) = agent.call(RUN, "mint_kube_token", token()).await;
    assert_eq!(code, "conflict", "{body}");
    assert!(body["message"].as_str().unwrap().contains("100"), "{body}");
    clean(&agent).await;
}

/// The audit store failing says nothing about the cluster: the credential is
/// tried again after a minute, however often that happens. A cluster that
/// refuses is asked less and less often.
#[tokio::test]
#[serial_test::serial(world)]
async fn a_failed_audit_write_does_not_raise_the_backoff() {
    let (stub, store, agent) = booted().await;
    agent.call(RUN, "mint_kube_token", token()).await;
    expire(&agent).await;
    let pool = &agent.gw.state_db;
    let config = config_of(&[stub.server_yaml("k", &[])]);
    let mut waits = Vec::new();
    for table in ["audit_call_intents", "audit_calls"] {
        for sql in [
            "CREATE FUNCTION refuse_sweep() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN RAISE EXCEPTION 'refused by test'; END $$"
                .to_owned(),
            format!(
                "CREATE TRIGGER refuse_sweep BEFORE INSERT ON {table} FOR EACH ROW \
                 WHEN (NEW.user_sub LIKE 'dbmcp-system:%') EXECUTE FUNCTION refuse_sweep()"
            ),
        ] {
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(pool)
                .await
                .unwrap();
        }
        for _ in 0..3 {
            due_again(&agent).await;
            let _ = sweep_once(pool, &config).await;
            waits.push(next_try(&agent).await);
        }
        sqlx::query("DROP FUNCTION refuse_sweep() CASCADE")
            .execute(pool)
            .await
            .unwrap();
    }
    assert!(
        waits.iter().all(|wait| (30..=60).contains(wait)),
        "{waits:?}"
    );
    assert_eq!(live(&agent).await, 1);

    store
        .lock()
        .unwrap()
        .insert("undeletable".into(), json!({}));
    let mut waits = Vec::new();
    for _ in 0..3 {
        due_again(&agent).await;
        sweep_once(pool, &config).await.unwrap();
        waits.push(next_try(&agent).await);
    }
    assert!(
        waits[0] <= 60 && waits[1] > 60 && waits[2] > 120,
        "{waits:?}"
    );
    clean(&agent).await;
}

/// Seconds until the sweep takes the credential again.
async fn next_try(agent: &AgentGateway) -> i64 {
    sqlx::query_scalar(
        "SELECT extract(epoch FROM retry_at - now())::bigint FROM minted_credentials \
         WHERE user_sub = $1",
    )
    .bind(&agent.subject)
    .fetch_one(&agent.gw.state_db)
    .await
    .unwrap()
}
