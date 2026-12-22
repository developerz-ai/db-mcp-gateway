//! Issue and verify the gateway's own session JWT (HS256).
//!
//! Distinct from the IdP's ID token: we re-sign so we can revoke. The JWT
//! carries only what's needed to look the session up — the authoritative
//! record (groups, revocation, expiry) lives in the state DB.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use secrecy::{ExposeSecret, SecretSlice};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::errors::AuthError;
use super::session::SessionId;

const ISSUER: &str = "db-mcp-gateway";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub iss: String,
    pub sub: String,
    pub sid: Uuid,
    pub iat: u64,
    pub exp: u64,
}

/// Clock skew tolerated on `exp`. Explicit rather than the library default so
/// the session GC grace (`session_store::GC_GRACE`) is provably longer.
const LEEWAY_SECS: u64 = 30;

/// Session-JWT signer/verifier with its keys and validation built once, not
/// per request. `Debug` redacts the keys.
#[derive(Clone)]
pub struct SessionJwt {
    encoding: EncodingKey,
    decoding: DecodingKey,
    validation: Validation,
}

impl std::fmt::Debug for SessionJwt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionJwt").finish_non_exhaustive()
    }
}

impl SessionJwt {
    pub fn new(signing_key: &SecretSlice<u8>) -> Self {
        let signing_key = signing_key.expose_secret();
        let mut validation = Validation::new(Algorithm::HS256);
        validation.set_issuer(&[ISSUER]);
        validation.validate_exp = true;
        validation.leeway = LEEWAY_SECS;
        // We don't issue an aud claim; disable the default audience check.
        validation.validate_aud = false;
        Self {
            encoding: EncodingKey::from_secret(signing_key),
            decoding: DecodingKey::from_secret(signing_key),
            validation,
        }
    }

    pub fn issue(
        &self,
        session_id: SessionId,
        user_sub: &str,
        ttl: Duration,
    ) -> Result<String, AuthError> {
        let now = unix_now();
        let claims = SessionClaims {
            iss: ISSUER.to_string(),
            sub: user_sub.to_string(),
            sid: session_id.into(),
            iat: now,
            exp: now.saturating_add(ttl.as_secs()),
        };
        Ok(jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &self.encoding,
        )?)
    }

    /// `ExpiredSession` for a token this gateway did sign whose `exp` has
    /// passed: the signature is checked first, so a forgery is never told so.
    pub fn verify(&self, token: &str) -> Result<SessionClaims, AuthError> {
        jsonwebtoken::decode::<SessionClaims>(token, &self.decoding, &self.validation)
            .map(|data| data.claims)
            .map_err(|err| match err.kind() {
                ErrorKind::ExpiredSignature => AuthError::ExpiredSession,
                _ => AuthError::Jwt(err),
            })
    }
}

/// One-shot [`SessionJwt::issue`]; rebuilds the keys, so keep it off the
/// request path.
pub fn issue(
    signing_key: &SecretSlice<u8>,
    session_id: SessionId,
    user_sub: &str,
    ttl: Duration,
) -> Result<String, AuthError> {
    SessionJwt::new(signing_key).issue(session_id, user_sub, ttl)
}

/// One-shot [`SessionJwt::verify`]; rebuilds the keys, so keep it off the
/// request path.
pub fn verify(signing_key: &SecretSlice<u8>, token: &str) -> Result<SessionClaims, AuthError> {
    SessionJwt::new(signing_key).verify(token)
}

fn unix_now() -> u64 {
    // Pre-epoch clock would yield a JWT with iat/exp in the distant past, so
    // verification fails closed. Better than panicking on the hot path.
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(bytes: &[u8]) -> SecretSlice<u8> {
        bytes.to_vec().into()
    }

    #[test]
    fn round_trip_succeeds() {
        let key = &secret(b"test-key-please-ignore");
        let sid = SessionId::new();
        let token = issue(key, sid, "user-42", Duration::from_secs(300)).unwrap();
        let claims = verify(key, &token).unwrap();
        assert_eq!(claims.sub, "user-42");
        assert_eq!(claims.sid, Uuid::from(sid));
        assert_eq!(claims.iss, ISSUER);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let sid = SessionId::new();
        let token = issue(&secret(b"key-a"), sid, "user", Duration::from_secs(300)).unwrap();
        assert!(verify(&secret(b"key-b"), &token).is_err());
    }

    #[test]
    fn expired_token_is_rejected() {
        // Construct directly with exp far enough in the past that the leeway
        // can't save it.
        let key = b"k";
        let sid = SessionId::new();
        let now = unix_now();
        let claims = SessionClaims {
            iss: ISSUER.into(),
            sub: "u".into(),
            sid: sid.into(),
            iat: now - 600,
            exp: now - 300,
        };
        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(key),
        )
        .unwrap();
        assert!(matches!(
            verify(&secret(key), &token),
            Err(AuthError::ExpiredSession)
        ));
        assert!(
            matches!(verify(&secret(b"other"), &token), Err(AuthError::Jwt(_))),
            "an expired forgery is a forgery"
        );
    }

    #[test]
    fn expiry_within_leeway_still_verifies() {
        let key = b"k";
        let now = unix_now();
        let claims = SessionClaims {
            iss: ISSUER.into(),
            sub: "u".into(),
            sid: SessionId::new().into(),
            iat: now - 600,
            exp: now - (LEEWAY_SECS / 2),
        };
        let token = jsonwebtoken::encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(key),
        )
        .unwrap();
        assert!(SessionJwt::new(&secret(key)).verify(&token).is_ok());
    }

    #[test]
    fn debug_carries_no_key_material() {
        let rendered = format!("{:?}", SessionJwt::new(&secret(b"super-secret-key")));
        assert!(!rendered.contains("super-secret-key"), "{rendered}");
    }
}
