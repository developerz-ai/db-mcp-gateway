use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::cluster::{RUN, ca_file, gateway, ok, port, web};

/// GET `path` at the API server as `token`; the HTTP status.
pub async fn as_token(token: &str, path: &str) -> u16 {
    let ca = std::fs::read(ca_file()).unwrap();
    let client = reqwest::Client::builder()
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .build()
        .unwrap();
    let url = format!("https://127.0.0.1:{}{path}", port());
    let response = client.get(url).bearer_auth(token).send().await.unwrap();
    response.status().as_u16()
}

#[tokio::test]
#[ignore = "needs a cluster: bin/test-k8s"]
async fn a_minted_token_works_until_it_is_released() {
    let agent = gateway("{ namespaces: [web] }").await;
    let args = web(json!({ "service_account": "reader", "ttl_seconds": 600 }));
    let minted = ok(&agent, "mint_kube_token", args).await;
    let token = minted["token"].as_str().unwrap();
    let pods = "/api/v1/namespaces/web/pods";
    assert_eq!(as_token(token, pods).await, 200);
    for outside in [
        "/api/v1/namespaces/web/secrets",
        "/api/v1/namespaces/other/pods",
    ] {
        assert_eq!(as_token(token, outside).await, 403, "{outside}");
    }
    let stored = agent.stored_text().await;
    assert!(stored.contains("reader") && !stored.contains(token));

    ok(&agent, "release_mints", json!({})).await;
    // The API server caches an accepted token for a few seconds.
    let deadline = Instant::now() + Duration::from_secs(60);
    while as_token(token, pods).await != 401 {
        assert!(Instant::now() < deadline, "the released token still works");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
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
