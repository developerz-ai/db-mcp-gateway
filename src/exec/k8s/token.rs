//! Issuing and ending one short-lived service-account token.
//!
//! The token is bound to a Secret made for it alone: the API server refuses a
//! bound token the moment its Secret is gone, so deleting the Secret ends the
//! token before its expiry. The Secret holds nothing.

use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde_json::{Value, json};

use super::resource::namespaced_path;
use super::{ClusterClient, ClusterError, Write};

/// Every bound Secret starts with this, and the gateway deletes no other.
pub const SECRET_PREFIX: &str = "dbmcp-mint-";

/// How far the cluster's clock may be ahead of the gateway's.
pub const CLOCK_SKEW: chrono::Duration = chrono::Duration::seconds(60);

#[derive(Debug)]
pub struct IssuedToken {
    pub token: SecretString,
    /// As the API server set it.
    pub expires_at: DateTime<Utc>,
}

/// On `Err` the Secret may exist: the caller ends it by name.
pub async fn issue_token(
    client: &ClusterClient,
    namespace: &str,
    service_account: &str,
    secret: &str,
    ttl_secs: u32,
) -> Result<IssuedToken, ClusterError> {
    let secrets = namespaced_path("v1", namespace, "secrets", None)?;
    let bound = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": bound_name(secret)?,
            "labels": { "app.kubernetes.io/managed-by": "db-mcp-gateway" },
        },
        "type": "Opaque",
    });
    let created = client.write(Write::Create, &secrets, &bound, false).await?;
    let uid = text(&created["metadata"]["uid"])?;
    let account = namespaced_path("v1", namespace, "serviceaccounts", Some(service_account))?;
    let request = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": {
            "expirationSeconds": ttl_secs,
            "boundObjectRef": { "apiVersion": "v1", "kind": "Secret", "name": secret, "uid": uid },
        },
    });
    let issued = client
        .write(Write::Create, &format!("{account}/token"), &request, false)
        .await?;
    Ok(IssuedToken {
        token: SecretString::from(text(&issued["status"]["token"])?),
        expires_at: text(&issued["status"]["expirationTimestamp"])?
            .parse()
            .map_err(|_| ClusterError::Malformed)?,
    })
}

/// Delete the bound Secret; `false` when there was none.
pub async fn revoke_token(
    client: &ClusterClient,
    namespace: &str,
    secret: &str,
) -> Result<bool, ClusterError> {
    let path = namespaced_path("v1", namespace, "secrets", Some(bound_name(secret)?))?;
    match client.write(Write::Delete, &path, &json!({}), false).await {
        Ok(_) => Ok(true),
        Err(ClusterError::NotFound) => Ok(false),
        Err(err) => Err(err),
    }
}

fn bound_name(secret: &str) -> Result<&str, ClusterError> {
    if secret.starts_with(SECRET_PREFIX) {
        Ok(secret)
    } else {
        Err(ClusterError::Config("minted secret name"))
    }
}

fn text(value: &Value) -> Result<&str, ClusterError> {
    value.as_str().ok_or(ClusterError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_bound_secret_can_be_deleted() {
        assert!(bound_name("db-password").is_err());
        assert!(bound_name("dbmcp-mint-0a1b").is_ok());
    }
}
