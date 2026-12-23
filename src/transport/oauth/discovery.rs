use axum::Json;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::super::app_state::OAuthState;

use super::urls::{MCP_SCOPE, base_url};

/// `GET /.well-known/oauth-protected-resource[/…]` — names this gateway as its
/// own authorization server. Mounted at both the bare path and the
/// `mcp_path`-suffixed path so clients that key the well-known by resource path
/// (RFC 9728 §3.1) find it either way.
pub async fn protected_resource_metadata(State(state): State<OAuthState>) -> Response {
    let base = match base_url(&state) {
        Ok(b) => b,
        Err(e) => return *e,
    };
    let resource = format!("{}{}", base, state.mcp_path);
    Json(json!({
        "resource": resource,
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [MCP_SCOPE],
    }))
    .into_response()
}

/// `GET /.well-known/oauth-authorization-server` (and an `openid-configuration`
/// alias) — RFC 8414 metadata pointing at this gateway's bridge endpoints.
pub async fn authorization_server_metadata(State(state): State<OAuthState>) -> Response {
    let base = match base_url(&state) {
        Ok(b) => b,
        Err(e) => return *e,
    };
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "registration_endpoint": format!("{base}/register"),
        "revocation_endpoint": format!("{base}/revoke"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        // Left out, RFC 8414 §2 reads it as `client_secret_basic`: a secret
        // no registration here ever issues.
        "revocation_endpoint_auth_methods_supported": ["none"],
        "scopes_supported": [MCP_SCOPE],
        // `authorization_response_iss_parameter_supported` (RFC 9207 §3) is
        // left out until the next minor. It lets a client refuse an answer
        // without `iss`, which is what a pod of the release before this one
        // sends when it finishes a login during a rolling update.
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use serde_json::Value;

    use super::*;
    use crate::transport::app_state::offline_for_tests;

    /// RFC 8414 §2 defaults an absent list to `client_secret_basic`.
    #[tokio::test]
    async fn every_endpoint_a_client_authenticates_to_says_none() {
        let response = authorization_server_metadata(State(offline_for_tests().oauth)).await;
        let body = to_bytes(response.into_body(), 4096).await.unwrap();
        let metadata: Value = serde_json::from_slice(&body).unwrap();
        for endpoint in ["token", "revocation"] {
            let methods = &metadata[format!("{endpoint}_endpoint_auth_methods_supported")];
            assert_eq!(methods, &json!(["none"]), "{endpoint}");
        }
    }
}
