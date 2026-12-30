//! `mint_kube_token` and `mint_secret` against a stub cluster that remembers
//! its Secrets. A token appears once, in the answer, and in no row and no log
//! line; a secret value appears nowhere.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use tracing_subscriber::layer::SubscriberExt;

use crate::common::agent::{AgentGateway, boot};
use crate::common::audit::latest_audit;
use crate::common::cleanup::delete_audit_calls;
use crate::common::cluster_stub::{ClusterStub, GATEWAY_TOKEN, Seen, status};
use crate::common::log_capture::BufWriter;

const RUN: Option<&str> = Some("run-1");
const MINTED: &str = "minted-kube-token-canary";
const GRANT: &str = "      - { server: k, action: mint, scope: { namespaces: [web] } }\n";
const SECRETS: &str = "/api/v1/namespaces/web/secrets";

type Store = Arc<Mutex<BTreeMap<String, Value>>>;

/// Secrets by name, and tokens for `reader`, and for accounts whose
/// issuer answers something else.
fn cluster(store: &Store, seen: &Seen) -> (u16, Value) {
    let account = seen
        .path
        .strip_prefix("/api/v1/namespaces/web/serviceaccounts/");
    if let Some(account) = account {
        let token = match account {
            "lost/token" => return status(504, MINTED),
            "garbled/token" => MINTED.to_owned(),
            "undated/token" => jwt(&json!({ "exp": ISSUED_AT + 600 })),
            "longer/token" => jwt(&json!({ "iat": ISSUED_AT, "exp": ISSUED_AT + 901 })),
            "longest/token" => jwt(&json!({ "iat": ISSUED_AT, "exp": ISSUED_AT + 900 })),
            _ => jwt(&json!({ "iat": ISSUED_AT, "exp": ISSUED_AT + 600 })),
        };
        // Right beside a token that says otherwise, as an API server set up to
        // extend tokens answers.
        let expiry = "2026-01-01T00:10:00Z";
        let issued = json!({ "token": token, "expirationTimestamp": expiry });
        return (201, json!({ "status": issued }));
    }
    let mut secrets = store.lock().unwrap();
    let Some(rest) = seen.path.strip_prefix(SECRETS) else {
        return (404, json!({}));
    };
    let name = rest.trim_start_matches('/').to_owned();
    match (seen.method.as_str(), secrets.contains_key(&name)) {
        ("POST", _) => {
            let mut secret = seen.body.clone();
            let name = secret["metadata"]["name"].as_str().unwrap().to_owned();
            secret["metadata"]["uid"] = "uid-1".into();
            // A mutating admission webhook that writes its own value.
            if name == "rewritten" {
                let own = base64::engine::general_purpose::STANDARD.encode("webhook-own");
                for value in secret["data"].as_object_mut().unwrap().values_mut() {
                    *value = own.clone().into();
                }
            }
            secret["metadata"]["resourceVersion"] = "5".into();
            secrets.insert(name, secret.clone());
            (201, secret)
        }
        (_, false) => status(404, "no such secret"),
        ("GET", true) => (200, secrets[&name].clone()),
        (_, true) => {
            let patch = seen.body["data"].as_object().unwrap().clone();
            let secret = secrets.get_mut(&name).unwrap();
            secret["data"].as_object_mut().unwrap().extend(patch);
            (200, secret.clone())
        }
    }
}

/// When the stub's issuer signs, by its own clock: 2026-01-01T00:00:00Z. The
/// gateway's clock plays no part.
const ISSUED_AT: i64 = 1_767_225_600;

/// A token with `claims`; its signature is what the tests search for.
fn jwt(claims: &Value) -> String {
    let part = |value: &Value| URL_SAFE_NO_PAD.encode(value.to_string());
    format!(
        "{}.{}.{MINTED}",
        part(&json!({ "alg": "RS256" })),
        part(claims)
    )
}

async fn booted() -> (ClusterStub, Store, AgentGateway) {
    let store = Store::default();
    let behind = Arc::clone(&store);
    let stub = ClusterStub::spawn(move |seen| cluster(&behind, seen)).await;
    let accounts = ["reader", "longest", "longer", "undated", "garbled", "lost"]
        .map(|name| format!("{{ namespace: web, name: {name} }}"))
        .join(", ");
    let lists = format!("mint_service_accounts: [{accounts}]");
    let agent = boot(&stub.server_yaml("k", &[&lists]), GRANT).await;
    (stub, store, agent)
}

fn token(account: &str) -> Value {
    json!({ "server": "k", "namespace": "web", "service_account": account, "reason": "deploy" })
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

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_minted_token_is_shown_once_and_recorded_nowhere() {
    let (logs, _guard) = capture();
    let (stub, _store, agent) = booted().await;
    let (code, body) = agent.call(RUN, "mint_kube_token", token("reader")).await;
    assert_eq!(code, "ok", "{body}");
    assert_eq!(
        body,
        json!({
            "token": jwt(&json!({ "iat": ISSUED_AT, "exp": ISSUED_AT + 600 })),
            "service_account": "web/reader",
            // The token's `exp`, plus the minute the API server still takes
            // it after that.
            "expires_at": "2026-01-01T00:11:00Z",
        })
    );
    // One request, and nothing stored in the cluster beside it.
    let writes = stub.writes();
    assert_eq!(writes.len(), 1, "{writes:?}");
    assert_eq!(writes[0].body["spec"], json!({ "expirationSeconds": 600 }));

    let pool = &agent.gw.state_db;
    let row = latest_audit(pool, &agent.subject, "mint_kube_token", "mint").await;
    assert_eq!(
        row.authorization_grants,
        Some(json!([{
            "source":"yaml", "subject_kind":"group", "subject_name":"svc-agents",
            "server":"k", "database":"", "action":"mint",
            "block":0, "position":0
        }]))
    );
    assert!(row.permissions_version.unwrap()["yaml"].is_string());
    assert_eq!(
        row.sql.as_deref(),
        Some("mint kube_token subject=reader scope=web ttl_seconds=600")
    );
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
    delete_audit_calls(pool, &agent.subject).await;
}

/// A token that lives longer than agreed, whatever the answer beside it says,
/// one whose life nobody can read, and an answer that never came: nobody gets a
/// value, in the answer or elsewhere.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_token_the_gateway_cannot_vouch_for_is_not_handed_out() {
    let (logs, _guard) = capture();
    let (_stub, _store, agent) = booted().await;
    for (account, expected, write) in [
        ("longer", "unsafe_operation", "not_applied"),
        ("undated", "internal", "unknown"),
        ("garbled", "internal", "unknown"),
        ("lost", "timeout", "unknown"),
    ] {
        let (code, body) = agent.call(RUN, "mint_kube_token", token(account)).await;
        assert_eq!(
            (code.as_str(), &body["write"]),
            (expected, &json!(write)),
            "{body}"
        );
        assert!(!body.to_string().contains(MINTED), "{body}");
    }
    let (code, body) = agent.call(RUN, "mint_kube_token", token("longest")).await;
    assert_eq!(
        (code.as_str(), &body["expires_at"]),
        ("ok", &json!("2026-01-01T00:16:00Z")),
        "{body}"
    );
    assert!(!agent.stored_text().await.contains(MINTED));
    assert!(!logs.contents().contains(MINTED));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_token_lives_ten_to_fifteen_minutes() {
    let (stub, _store, agent) = booted().await;
    for (ttl, expected) in [
        (599, "invalid_arguments"),
        (600, "ok"),
        (900, "ok"),
        (901, "invalid_arguments"),
        (3600, "invalid_arguments"),
    ] {
        let mut args = token("reader");
        args["ttl_seconds"] = json!(ttl);
        let (code, body) = agent.call(RUN, "mint_kube_token", args).await;
        assert_eq!(code, expected, "{ttl}: {body}");
    }
    assert_eq!(stub.writes().len(), 2);
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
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

    let row = latest_audit(&agent.gw.state_db, &agent.subject, "mint_secret", "mint").await;
    assert_eq!(
        row.authorization_grants,
        Some(json!([{
            "source":"yaml", "subject_kind":"group", "subject_name":"svc-agents",
            "server":"k", "database":"", "action":"mint",
            "block":0, "position":0
        }]))
    );
    assert!(row.permissions_version.unwrap()["yaml"].is_string());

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

    // A key without a value is somebody's all the same.
    store.lock().unwrap().get_mut("app").unwrap()["data"]["empty"] = Value::Null;
    let writes = stub.writes().len();
    for key in ["session-key", "empty"] {
        let (code, refusal) = agent.call(RUN, "mint_secret", secret("app", key)).await;
        assert_eq!(code, "conflict", "{key}: {refusal}");
        assert_eq!(refusal["write"], "not_applied");
        assert!(!refusal.to_string().contains(&value));
    }
    assert_eq!(stub.writes().len(), writes, "an existing key was written");

    let stored = agent.stored_text().await;
    let everywhere = format!("{body}{stored}{}", logs.contents());
    assert!(!everywhere.contains(&value) && !everywhere.contains(&encoded));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}

/// The cluster stored another value than the one minted: the change is made,
/// and the caller is told it is not the value it would fingerprint.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_key_rewritten_on_its_way_in_is_applied_and_reported_different() {
    let (_stub, store, agent) = booted().await;
    let (code, body) = agent
        .call(RUN, "mint_secret", secret("rewritten", "k"))
        .await;
    assert_eq!(
        (code.as_str(), &body["write"]),
        ("conflict", &json!("applied")),
        "{body}"
    );
    assert!(body.get("fingerprint").is_none(), "{body}");
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("not the value minted"), "{message}");
    let stored = store.lock().unwrap()["rewritten"]["data"]["k"].clone();
    assert!(!body.to_string().contains(stored.as_str().unwrap()));
    assert!(!body.to_string().contains("webhook-own"));
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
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
    delete_audit_calls(&agent.gw.state_db, &agent.subject).await;
}
