use axum::Json;
use axum::extract::rejection::{FormRejection, JsonRejection, QueryRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use serde_json::json;
use url::Url;
use uuid::Uuid;

use super::urls::issuer;
use crate::auth::oauth::{AuthFacade, OAuthBridge};
use crate::transport::errors::retry_later;

/// An authorization response: the client's redirect URI carrying `outcome`
/// (`code` or `error`), the client's own `state`, and `iss` (RFC 9207), which
/// tells a client that talks to several authorization servers that this one
/// answered.
pub(super) fn client_redirect(
    auth: &AuthFacade,
    bridge: &OAuthBridge,
    outcome: (&str, &str),
) -> Option<String> {
    let mut url = Url::parse(&bridge.client_redirect_uri).ok()?;
    {
        let mut query = url.query_pairs_mut();
        query
            .append_pair(outcome.0, outcome.1)
            .append_pair("state", &bridge.client_state);
        if let Some(issuer) = issuer(auth) {
            query.append_pair("iss", &issuer);
        }
    }
    Some(url.to_string())
}

pub(in crate::transport) fn redirect_with_error(
    auth: &AuthFacade,
    bridge: &OAuthBridge,
    error: &str,
) -> Response {
    match client_redirect(auth, bridge, ("error", error)) {
        Some(url) => Redirect::to(&url).into_response(),
        None => oauth_error(StatusCode::BAD_GATEWAY, error, "login failed"),
    }
}

pub(super) fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let body = Json(json!({ "error": error, "error_description": description }));
    let response = (status, body).into_response();
    if status == StatusCode::SERVICE_UNAVAILABLE {
        return retry_later(response);
    }
    response
}

/// The status of a refused body. axum answers `422` to one that parses but
/// does not fit (a repeated `grant_type`, `redirect_uris` that is not a list);
/// RFC 6749 §5.2 and RFC 7591 §3.2.2 define those errors as `400`.
fn refused_status(rejected: StatusCode) -> StatusCode {
    match rejected {
        StatusCode::UNPROCESSABLE_ENTITY => StatusCode::BAD_REQUEST,
        other => other,
    }
}

/// RFC 6749 §5.2 shape for a body axum could not decode (wrong content type,
/// unreadable or oversized body), instead of axum's plain-text rejection.
pub(super) fn form_rejected(rejection: &FormRejection) -> Response {
    oauth_error(
        refused_status(rejection.status()),
        "invalid_request",
        &rejection.body_text(),
    )
}

/// Same as [`form_rejected`], for an undecodable query string.
pub(in crate::transport) fn query_rejected(rejection: &QueryRejection) -> Response {
    oauth_error(
        rejection.status(),
        "invalid_request",
        &rejection.body_text(),
    )
}

/// RFC 7591 §3.2.2 shape for undecodable registration metadata.
pub(super) fn json_rejected(rejection: &JsonRejection) -> Response {
    oauth_error(
        refused_status(rejection.status()),
        "invalid_client_metadata",
        &rejection.body_text(),
    )
}

/// 128 bits from a CSPRNG (uuid v4): CSRF state, nonces, codes, refresh tokens.
pub(in crate::transport) fn random_token() -> String {
    Uuid::new_v4().simple().to_string()
}

#[cfg(test)]
mod tests {
    use axum::body::to_bytes;
    use axum::extract::{Form, FromRequest, Request, State};
    use axum::http::header::{CONTENT_TYPE, RETRY_AFTER};
    use serde::Deserialize;
    use serde_json::Value;

    use super::super::discovery::authorization_server_metadata;
    use super::*;
    use crate::transport::app_state::offline_for_tests;

    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Body {
        grant_type: Option<String>,
        redirect_uris: Option<Vec<String>>,
    }

    fn request(content_type: &str, body: &'static str) -> Request {
        Request::post("/token")
            .header(CONTENT_TYPE, content_type)
            .body(body.into())
            .expect("request")
    }

    #[tokio::test]
    async fn a_body_that_does_not_fit_is_a_400_not_a_422() {
        let repeated = request(
            "application/x-www-form-urlencoded",
            "grant_type=refresh_token&grant_type=refresh_token",
        );
        let rejection = Form::<Body>::from_request(repeated, &()).await.unwrap_err();
        assert_eq!(form_rejected(&rejection).status(), StatusCode::BAD_REQUEST);

        let mistyped = request("application/json", r#"{"redirect_uris":"not-a-list"}"#);
        let rejection = Json::<Body>::from_request(mistyped, &()).await.unwrap_err();
        assert_eq!(json_rejected(&rejection).status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn only_an_outage_says_when_to_retry() {
        let outage = oauth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            "",
        );
        assert_eq!(outage.headers()[RETRY_AFTER], "5");
        let refusal = oauth_error(StatusCode::BAD_REQUEST, "invalid_grant", "");
        assert!(!refusal.headers().contains_key(RETRY_AFTER));
    }

    fn bridge(redirect_uri: &str) -> OAuthBridge {
        OAuthBridge {
            client_id: "mcp-1".into(),
            client_name: None,
            client_redirect_uri: redirect_uri.into(),
            client_state: "client state&x=1".into(),
            code_challenge: String::new(),
            resource: None,
        }
    }

    /// Success and error alike: the client's own query kept, `state` echoed,
    /// and `iss` the metadata's `issuer` byte for byte, whatever the public
    /// URL looks like. A client drops the sign-in on any difference.
    #[tokio::test]
    async fn every_client_redirect_names_the_metadata_issuer() {
        for (public_url, expected) in [
            (
                "https://db.example.com/auth/callback",
                "https://db.example.com",
            ),
            (
                "https://db.example.com/gateway/auth/callback",
                "https://db.example.com",
            ),
            ("https://db.example.com/", "https://db.example.com"),
            (
                "https://DB.Example.com:443/auth/callback/",
                "https://db.example.com",
            ),
            (
                "https://db.example.com:8443/auth/callback",
                "https://db.example.com:8443",
            ),
            (
                "http://localhost:8443/auth/callback",
                "http://localhost:8443",
            ),
        ] {
            let mut oauth = offline_for_tests().oauth;
            let mut config = (*oauth.auth.config).clone();
            config.redirect_url = public_url.into();
            oauth.auth.config = config.into();
            let metadata = authorization_server_metadata(State(oauth.clone())).await;
            let metadata = to_bytes(metadata.into_body(), 4096).await.expect("body");
            let metadata: Value = serde_json::from_slice(&metadata).expect("json");
            assert_eq!(metadata["issuer"], expected, "{public_url}");
            // Sent, not promised: older replicas answer without it.
            let promised = &metadata["authorization_response_iss_parameter_supported"];
            assert_eq!(promised, &Value::Null, "{public_url}");

            let bridge = bridge("http://127.0.0.1:9/cb?own=1");
            for outcome in [("code", "abc"), ("error", "access_denied")] {
                let url = client_redirect(&oauth.auth, &bridge, outcome).expect("valid");
                let pairs: Vec<(String, String)> = Url::parse(&url)
                    .expect("a url")
                    .query_pairs()
                    .into_owned()
                    .collect();
                let expected = [
                    ("own", "1"),
                    outcome,
                    ("state", "client state&x=1"),
                    ("iss", expected),
                ];
                let expected = expected.map(|(key, value)| (key.to_owned(), value.to_owned()));
                assert_eq!(pairs, expected, "{public_url}");
            }
        }
    }
}
