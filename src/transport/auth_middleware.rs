//! Bearer-auth middleware for the MCP POST endpoint.
//!
//! Two credential kinds are accepted, tried in order:
//!
//! 1. **Service token** — a static bearer from `service_accounts:` (spec 14),
//!    matched constant-time against the boot-resolved store. Carries its own
//!    permissions group + audit identity; no session row exists.
//! 2. **Session JWT** — the gateway-issued JWT from the OIDC login flow,
//!    verified then resolved in the store (which honors revocation and expiry).
//!
//! On success, an `Identity` is attached to request extensions for downstream
//! handlers and the audit layer to read; a service token also attaches its
//! account's `ServicePolicy`.

use axum::Json;
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::auth::{AuthError, Identity, SessionId, SessionStore};

use super::app_state::OAuthState;
use super::auth_routes::{LOGIN_URL, auth_error_fields};
use super::oauth;
use super::request_id::GatewayRequestId;
use crate::auth::oauth::AuthFacade;

pub async fn bearer_auth(
    State(state): State<OAuthState>,
    mut req: Request,
    next: Next,
) -> Response {
    let auth = &state.auth;
    let token = match bearer_token(&req) {
        Ok(t) => t.to_string(),
        Err(err) => return unauthorized(&state, &req, err),
    };

    // Service tokens first: an exact static match needs no DB round-trip, and
    // a non-match costs nothing (constant-time compare against a handful of
    // configured values) before the JWT path runs unchanged.
    let identity = match auth.service_tokens.load().authenticate_caller(&token) {
        Some((identity, policy)) => {
            // Read by the concurrency limiter and the upstream-header check.
            req.extensions_mut().insert(policy);
            identity
        }
        None => match resolve_identity(auth, &token).await {
            Ok(id) => id,
            Err(err) if err.is_credential_failure() => return unauthorized(&state, &req, err),
            // State-DB / gateway failure: a 5xx with no challenge — re-login
            // would not fix it, and a state-DB blip must not sign users out.
            Err(err) => {
                tracing::warn!(error = %err, request_id = %GatewayRequestId::of(&req), "bearer check failed");
                return err.into_response();
            }
        },
    };

    tracing::debug!(user_sub = %identity.user_sub, session = ?identity.session_id, "request authenticated");
    req.extensions_mut().insert(identity);
    next.run(req).await
}

fn bearer_token(req: &Request) -> Result<&str, AuthError> {
    let header = req
        .headers()
        .get(AUTHORIZATION)
        .ok_or(AuthError::MissingBearer)?
        .to_str()
        .map_err(|_| AuthError::MissingBearer)?;
    // RFC 9110 §11.1: the scheme is case-insensitive.
    match header.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => Ok(token.trim_start()),
        _ => Err(AuthError::MissingBearer),
    }
}

async fn resolve_identity(auth: &AuthFacade, token: &str) -> Result<Identity, AuthError> {
    let claims = auth.jwt.verify(token)?;
    // Boxed, or every request holds the state of a lookup, 18 KB and more.
    Box::pin(lookup(&auth.sessions, SessionId::from(claims.sid))).await
}

async fn lookup(sessions: &SessionStore, id: SessionId) -> Result<Identity, AuthError> {
    sessions.lookup(id).await
}

fn unauthorized(state: &OAuthState, req: &Request, err: AuthError) -> Response {
    // Only the typed reason — never embed the token or the underlying error
    // string. `login_url` is stable; agents redirect users there.
    let (category, code) = auth_error_fields(&err);
    let request_id = GatewayRequestId::of(req);
    let presented = !matches!(err, AuthError::MissingBearer);
    // A request without a bearer is how every OAuth client opens; a refused
    // bearer is an agent that stays locked out until someone looks.
    if presented {
        tracing::info!(%request_id, code, "bearer refused");
    }
    let body = json!({
        "error": { "category": category, "code": code },
        "login_url": LOGIN_URL,
        "request_id": request_id.to_string(),
    });
    let mut response = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
    // RFC 9728 §5.1 / MCP Authorization spec: point spec-compliant clients at
    // the protected-resource metadata so they can discover the authorization
    // server and run the OAuth flow. Without this header, a client like Claude
    // Code falls back to probing `/.well-known/*` blindly and reports an
    // opaque discovery error on the 404s.
    // If base_url fails (unparseable configured redirect_url), propagate its
    // OAuth error response — a stable `server_error` body — rather than a bare
    // 500, so the client sees the gateway is broken, not their credentials.
    let base = match oauth::base_url(state) {
        Ok(base) => base,
        Err(response) => return *response,
    };
    // RFC 6750 §3.1: `error` only when a token was presented.
    let error = if presented {
        ", error=\"invalid_token\""
    } else {
        ""
    };
    let www = format!(
        "Bearer resource_metadata=\"{}\"{error}",
        oauth::resource_metadata_url(&base)
    );
    if let Ok(value) = HeaderValue::from_str(&www) {
        response.headers_mut().insert(WWW_AUTHENTICATE, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use axum::body::Body;

    use super::*;
    use crate::transport::app_state::offline_for_tests;

    fn request(authorization: Option<&str>) -> Request {
        let mut request = Request::post("/mcp");
        if let Some(value) = authorization {
            request = request.header(AUTHORIZATION, value);
        }
        request.body(Body::empty()).unwrap()
    }

    #[test]
    fn the_bearer_scheme_is_case_insensitive() {
        for header in ["Bearer tok", "bearer tok", "BEARER tok", "Bearer  tok"] {
            assert_eq!(bearer_token(&request(Some(header))).unwrap(), "tok");
        }
        for header in [None, Some("Basic tok"), Some("Bearer"), Some("tok")] {
            assert!(bearer_token(&request(header)).is_err(), "{header:?}");
        }
    }

    /// RFC 6750 §3.1: a client that sent a token learns the token is the
    /// problem; one that sent none is only told where to get one.
    #[tokio::test]
    async fn the_challenge_names_a_refused_token_but_not_a_missing_one() {
        let state = offline_for_tests().oauth;
        let challenge = |err| {
            let response = unauthorized(&state, &request(None), err);
            response.headers()[WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .to_owned()
        };
        let base = oauth::base_url(&state).unwrap();
        let metadata = oauth::resource_metadata_url(&base);
        let missing = format!("Bearer resource_metadata=\"{metadata}\"");
        assert_eq!(challenge(AuthError::MissingBearer), missing);
        assert_eq!(
            challenge(AuthError::ExpiredSession),
            format!("{missing}, error=\"invalid_token\"")
        );
    }
}
