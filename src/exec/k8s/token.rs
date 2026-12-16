//! One short-lived service-account token from the TokenRequest API. The API
//! server stores nothing for it and refuses it from its expiry on, so there is
//! nothing to end and nothing to clean up.

use secrecy::SecretString;
use serde_json::{Value, json};

use super::resource::namespaced_path;
use super::{ClusterClient, ClusterError, Write};

#[derive(Debug)]
pub struct IssuedToken {
    pub token: SecretString,
    /// As the API server wrote it.
    pub expires_at: String,
}

pub async fn issue_token(
    client: &ClusterClient,
    namespace: &str,
    service_account: &str,
    ttl_secs: u32,
) -> Result<IssuedToken, ClusterError> {
    let account = namespaced_path("v1", namespace, "serviceaccounts", Some(service_account))?;
    let request = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": { "expirationSeconds": ttl_secs },
    });
    let issued = client
        .write(Write::Create, &format!("{account}/token"), &request, false)
        .await?;
    let text = |field: &str| -> Result<&str, ClusterError> {
        let value: &Value = &issued["status"][field];
        value.as_str().ok_or(ClusterError::Malformed)
    };
    Ok(IssuedToken {
        token: SecretString::from(text("token")?),
        expires_at: text("expirationTimestamp")?.to_owned(),
    })
}
