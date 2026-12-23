//! The auth handles every auth-aware HTTP handler reads through `AppState.auth`,
//! and the session/token operations that span more than one of them.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use chrono::Utc;

use super::{
    AuthCode, AuthCodes, Minted, PendingConsent, PendingFlows, RefreshTokens, Rotation, StoreError,
};
use crate::auth::{
    AuthConfig, AuthError, Identity, OidcClient, ServiceTokenStore, SessionId, SessionStore,
    jwt::SessionJwt,
};

#[derive(Clone, Debug)]
pub struct AuthFacade {
    pub config: Arc<AuthConfig>,
    /// Session-JWT signer/verifier, keys built once from
    /// `config.session_signing_key` rather than per request.
    pub jwt: SessionJwt,
    pub sessions: SessionStore,
    pub oidc: OidcClient,
    pub flows: PendingFlows,
    /// One-time authorization codes minted by the MCP OAuth bridge
    /// (`/authorize` → IdP → `/auth/callback` → here), redeemed at `/token`.
    /// Unused by the bespoke `/auth/login` JSON flow.
    pub codes: AuthCodes,
    /// Long-lived refresh tokens minted alongside each bridge access token, so
    /// MCP clients can silently renew an expired session without a fresh
    /// browser login. Rotated on every use (OAuth 2.1 public-client rule).
    pub refresh: RefreshTokens,
    /// Static bearer tokens for headless clients (spec 14), resolved from
    /// `service_accounts:` at boot and swapped whole on config reload, so a
    /// request sees either the old or the new set, never a mix. Empty when the
    /// config declares none — `bearer_auth` then falls straight through to the
    /// session-JWT path.
    pub service_tokens: Arc<ArcSwap<ServiceTokenStore>>,
}

/// What a refresh grant came to; the HTTP layer picks the OAuth error.
#[derive(Debug)]
pub enum Refreshed {
    Issued(IssuedTokens),
    /// Unknown, replayed or lapsed refresh token.
    Refused,
    /// The login is older than `GROUPS_MAX_AGE`; the user signs in again.
    ReloginRequired,
}

/// The bearer pair a `/token` response carries. `Debug` redacts both tokens.
pub struct IssuedTokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in_secs: u64,
}

impl std::fmt::Debug for IssuedTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuedTokens")
            .field("expires_in_secs", &self.expires_in_secs)
            .finish_non_exhaustive()
    }
}

impl AuthFacade {
    /// Fresh authorization: spend `code` for a new session, its access JWT, and
    /// a refresh token starting a new chain paired with that session. `None`
    /// when the code is no longer there: spent, lapsed, or revoked with its
    /// subject since it was read.
    pub async fn redeem_code(
        &self,
        code: &AuthCode,
        refresh_token: String,
    ) -> Result<Option<IssuedTokens>, AuthError> {
        let session_ttl = self.login_session_ttl();
        let minted = self
            .refresh
            .redeem(
                &self.sessions,
                &self.codes,
                code,
                refresh_token,
                session_ttl,
            )
            .await?;
        minted.map(|minted| self.bearer_pair(minted)).transpose()
    }

    /// The user approved `consent`: spend it for `code`. `false` when it is no
    /// longer there: answered elsewhere, lapsed, or revoked with its subject
    /// since it was read. The code may be handed out only on `true`.
    pub async fn approve_consent(
        &self,
        consent_id: &str,
        consent: &PendingConsent,
        code: &str,
    ) -> Result<bool, StoreError> {
        self.flows
            .spend_consent(consent_id, consent, &self.codes, code)
            .await
    }

    /// Refresh grant: rotate `presented` into `refresh_token`, revoking the
    /// session the old token was paired with.
    pub async fn rotate_tokens(
        &self,
        presented: &str,
        refresh_token: String,
    ) -> Result<Refreshed, AuthError> {
        let rotation = self
            .refresh
            .rotate_within(
                &self.sessions,
                presented,
                refresh_token,
                self.config.session_ttl,
                self.oidc.options().groups_max_age,
            )
            .await?;
        Ok(match rotation {
            Rotation::Rotated(minted) => Refreshed::Issued(self.bearer_pair(minted)?),
            Rotation::Refused => Refreshed::Refused,
            Rotation::ReloginRequired => Refreshed::ReloginRequired,
        })
    }

    /// Lifetime of a session minted by a login happening now: the configured
    /// TTL, cut short so it never outlives `GROUPS_MAX_AGE`.
    pub fn login_session_ttl(&self) -> Duration {
        let session_ttl = self.config.session_ttl;
        match self.oidc.options().groups_max_age {
            Some(max_age) => session_ttl.min(max_age),
            None => session_ttl,
        }
    }

    /// RFC 7009 revocation of either token kind. `Ok` for an unknown, expired or
    /// forged token (§2.2); `Err` only when the state DB failed, so the caller
    /// can answer 503 instead of claiming a revoke that did not happen.
    pub async fn revoke_token(&self, token: &str) -> Result<(), AuthError> {
        if self.refresh.revoke(&self.sessions, token).await? {
            return Ok(());
        }
        match self.jwt.verify(token) {
            Ok(claims) => self.sessions.revoke(SessionId::from(claims.sid)).await,
            Err(_) => Ok(()),
        }
    }

    /// Logout: revoke every session and refresh chain of the caller's subject,
    /// so no other device keeps a live bearer for this identity.
    pub async fn logout(&self, identity: &Identity) -> Result<usize, AuthError> {
        self.refresh
            .end_all_for_sub(&self.sessions, &identity.user_sub)
            .await
    }

    /// Good for what is left of the stored session: the COMMIT may have taken
    /// its time. With nothing left the client refreshes at once, and is told
    /// whether it has to sign in again.
    fn bearer_pair(&self, minted: Minted) -> Result<IssuedTokens, AuthError> {
        let session = minted.session;
        let left = (session.expires_at - Utc::now())
            .to_std()
            .unwrap_or_default();
        Ok(IssuedTokens {
            access_token: self.jwt.issue(session.id, &session.user_sub, left)?,
            refresh_token: minted.refresh_token,
            expires_in_secs: left.as_secs(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::app_state::offline_for_tests;

    #[tokio::test]
    async fn a_pair_delivered_late_ends_with_its_stored_session() {
        let auth = offline_for_tests().oauth.auth;
        for (left, expected) in [(90, 80..=90), (-2, 0..=0)] {
            let mut session =
                SessionStore::prepare("u", "u@example.com", &[], Duration::ZERO, None);
            session.expires_at += chrono::Duration::seconds(left);
            let refresh_token = "r".to_owned();
            let minted = Minted {
                session,
                refresh_token,
            };
            let pair = auth.bearer_pair(minted).expect("signed");
            let claims = auth.jwt.verify(&pair.access_token).expect("in the leeway");
            assert!(expected.contains(&pair.expires_in_secs), "{pair:?}");
            assert_eq!(claims.exp - claims.iat, pair.expires_in_secs);
        }
    }
}
