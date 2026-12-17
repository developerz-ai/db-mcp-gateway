use serde_json::{Value, json};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::cluster::{RUN, ca_file, gateway, ok, port, token_file, web};

fn client() -> reqwest::Client {
    let ca = std::fs::read(ca_file()).unwrap();
    reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .build()
        .unwrap()
}

fn url(path: &str) -> String {
    format!("https://127.0.0.1:{}{path}", port())
}

/// GET `path` at the API server as `token`; the HTTP status.
pub async fn as_token(token: &str, path: &str) -> u16 {
    let response = client().get(url(path)).bearer_auth(token).send().await;
    response.unwrap().status().as_u16()
}

/// A merge patch of `path` as the gateway's own service account, to set up
/// what no tool may do; the HTTP status.
pub async fn as_gateway(path: &str, patch: &Value) -> u16 {
    let token = std::fs::read_to_string(token_file()).unwrap();
    let response = client()
        .patch(url(path))
        .bearer_auth(token.trim())
        .header("content-type", "application/merge-patch+json")
        .body(patch.to_string())
        .send()
        .await;
    response.unwrap().status().as_u16()
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_minted_token_works_where_its_account_may_and_ends_by_itself() {
    let agent = gateway("{ namespaces: [web] }").await;
    let args = web(json!({ "service_account": "reader" }));
    let before = chrono::Utc::now();
    let minted = ok(&agent, "mint_kube_token", args).await;
    let expires_at: chrono::DateTime<chrono::Utc> =
        minted["expires_at"].as_str().unwrap().parse().unwrap();
    let life = (expires_at - before).num_seconds();
    assert!((540..=660).contains(&life), "{life} s");
    let token = minted["token"].as_str().unwrap();
    // The end reported is the one the token carries, which the API server
    // checks on every request.
    let claims = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    let claims: Value = serde_json::from_slice(&claims).unwrap();
    assert_eq!(
        claims["exp"].as_i64(),
        Some(expires_at.timestamp()),
        "{claims}"
    );
    assert_eq!(as_token(token, "/api/v1/namespaces/web/pods").await, 200);
    for outside in [
        "/api/v1/namespaces/web/secrets",
        "/api/v1/namespaces/other/pods",
    ] {
        assert_eq!(as_token(token, outside).await, 403, "{outside}");
    }
    let stored = agent.stored_text().await;
    assert!(stored.contains("reader") && !stored.contains(token));
}

/// The claims of `token`.
fn claims_of(token: &str) -> Value {
    let claims = URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1).unwrap())
        .unwrap();
    serde_json::from_slice(&claims).unwrap()
}

/// `claims` signed as the cluster signs its service-account tokens, under the
/// key id of `like`.
fn signed_as_cluster(claims: &Value, like: &str) -> String {
    let key = std::env::var("TARGET_K8S_SA_KEY_FILE")
        .unwrap_or_else(|_| panic!("TARGET_K8S_SA_KEY_FILE is unset; run bin/test-k8s"));
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(&std::fs::read(key).unwrap()).unwrap();
    let header = jsonwebtoken::decode_header(like).unwrap();
    jsonwebtoken::encode(&header, claims, &key).unwrap()
}

/// After its `exp`, which is the `expires_at` reported, the API server takes
/// the token no more. TokenRequest refuses a life under ten minutes and the
/// authenticator allows a minute of clock skew, so the real end is eleven
/// minutes away: the same claims, signed again with the cluster's own key and
/// moved two minutes past their end, stand in for the wait. Signed again
/// unmoved they are taken, so the clock is what the server refused.
#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_minted_token_is_refused_after_its_reported_end() {
    let agent = gateway("{ namespaces: [web] }").await;
    let minted = ok(
        &agent,
        "mint_kube_token",
        web(json!({ "service_account": "reader" })),
    )
    .await;
    let token = minted["token"].as_str().unwrap();
    let claims = claims_of(token);
    let expires_at: chrono::DateTime<chrono::Utc> =
        minted["expires_at"].as_str().unwrap().parse().unwrap();
    assert_eq!(claims["exp"].as_i64(), Some(expires_at.timestamp()));
    let pods = "/api/v1/namespaces/web/pods";
    assert_eq!(
        as_token(&signed_as_cluster(&claims, token), pods).await,
        200
    );

    let back = expires_at.timestamp() - chrono::Utc::now().timestamp() + 120;
    let mut ended = claims.clone();
    for field in ["iat", "nbf", "exp"] {
        ended[field] = json!(claims[field].as_i64().unwrap() - back);
    }
    assert_eq!(as_token(&signed_as_cluster(&ended, token), pods).await, 401);
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_secret_is_created_extended_and_never_replaced() {
    let agent = gateway("cluster_wide").await;
    let name = format!("minted-{}", uuid::Uuid::new_v4().simple());
    let key = |key: &str| web(json!({ "secret": name, "key": key }));
    let first = ok(&agent, "mint_secret", key("one")).await;
    ok(&agent, "mint_secret", key("two")).await;
    let (code, body) = agent.call(RUN, "mint_secret", key("one")).await;
    assert_eq!(code, "conflict", "{body}");
    let got = ok(
        &agent,
        "k8s_get",
        web(json!({ "resource": "secrets", "name": name })),
    )
    .await;
    assert_eq!(got["object"]["data_keys"], json!(["one", "two"]));
    assert!(
        first["fingerprint"]
            .as_str()
            .unwrap()
            .starts_with("sha256:")
    );

    // RBAC binds the mint role in `web` alone, whatever the grant says.
    let mut elsewhere: Value = key("one");
    elsewhere["namespace"] = "other".into();
    let (code, body) = agent.call(RUN, "mint_secret", elsewhere).await;
    assert_eq!(code, "permission_denied", "{body}");
}
