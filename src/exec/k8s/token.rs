//! One short-lived service-account token from the TokenRequest API. The API
//! server stores nothing for it and refuses it from its end on, so there is
//! nothing to end and nothing to clean up.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, TimeDelta, Utc};
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::json;

use super::resource::object_path;
use super::{ClusterClient, ClusterError, Write};

/// How long past its `exp` the API server still takes a token: the
/// service-account authenticator checks `exp` with go-jose's default leeway,
/// one minute, for clocks that disagree.
pub const VERIFIER_LEEWAY: TimeDelta = TimeDelta::seconds(60);

#[derive(Debug)]
pub struct IssuedToken {
    pub token: SecretString,
    /// When the API server takes the token no more: its own `exp`, plus
    /// [`VERIFIER_LEEWAY`]. The answer's `expirationTimestamp` may name an
    /// earlier time.
    pub expires_at: DateTime<Utc>,
    /// From the token's `iat` to [`Self::expires_at`], both of the issuer's
    /// clock: how long it can be used.
    pub lifetime: TimeDelta,
}

#[derive(Debug, Deserialize)]
struct Claims {
    #[serde(with = "chrono::serde::ts_seconds")]
    iat: DateTime<Utc>,
    #[serde(with = "chrono::serde::ts_seconds")]
    exp: DateTime<Utc>,
}

pub async fn issue_token(
    client: &ClusterClient,
    namespace: &str,
    service_account: &str,
    ttl_secs: u32,
) -> Result<IssuedToken, ClusterError> {
    let name = Some(service_account);
    let account = object_path("v1", Some(namespace), "serviceaccounts", name)?;
    let request = json!({
        "apiVersion": "authentication.k8s.io/v1",
        "kind": "TokenRequest",
        "spec": { "expirationSeconds": ttl_secs },
    });
    let issued = client
        .write(Write::Create, &format!("{account}/token"), &request, false)
        .await?;
    let token = issued["status"]["token"].as_str();
    let token = token.ok_or(ClusterError::Malformed)?;
    let Claims { iat, exp } = claims(token).ok_or(ClusterError::Malformed)?;
    let expires_at = exp + VERIFIER_LEEWAY;
    Ok(IssuedToken {
        token: SecretString::from(token),
        expires_at,
        lifetime: expires_at - iat,
    })
}

/// The claims of a JWT, unverified: it came from the issuer itself.
fn claims(token: &str) -> Option<Claims> {
    let payload = URL_SAFE_NO_PAD.decode(token.split('.').nth(1)?).ok()?;
    serde_json::from_slice(&payload).ok()
}
