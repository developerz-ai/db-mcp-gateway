//! One-time authorization codes for the MCP OAuth bridge.
//!
//! Two backends behind one API, as for [`super::PendingFlows`]: the shared
//! state DB (`oauth_auth_codes`, migration 0022) in production, so `/token`
//! may land on any replica; an in-process map for tests.

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use sqlx::PgPool;
use tokio::sync::Mutex;

use super::{GrantIdentity, StoreError, hash_secret};
use crate::auth::state_deadline::{bounded, bounded_sweep};
use crate::state::oauth::{self as db, AuthCodeRow, NewAuthCode};

/// Cap on live authorization codes. Each code is one-time and redeemed
/// immediately; this cap bounds storage from unused/leaked codes.
pub(super) const AUTH_CODES_MAX_SIZE: usize = 10_000;

/// TTL for a minted authorization code. Codes are one-time and redeemed
/// immediately by the client, so this is deliberately tight (OAuth 2.1
/// recommends ≤ 10 min; we use 1).
pub(super) const CODE_TTL: Duration = Duration::seconds(60);

/// One-time authorization codes for the MCP OAuth bridge. A code maps to the
/// verified identity plus the PKCE challenge to verify at `/token`. The session
/// and tokens are minted only when the code is redeemed, so an abandoned login
/// leaves no orphan session.
#[derive(Clone)]
pub struct AuthCodes {
    backend: Backend,
}

#[derive(Clone)]
enum Backend {
    Db(PgPool),
    Memory(Arc<Mutex<HashMap<[u8; 32], AuthCode>>>),
}

impl Default for AuthCodes {
    fn default() -> Self {
        Self {
            backend: Backend::Memory(Arc::default()),
        }
    }
}

#[derive(Clone)]
pub struct AuthCode {
    /// Verified IdP identity to mint the session from at redemption.
    pub identity: GrantIdentity,
    /// PKCE S256 challenge the redeeming `code_verifier` must satisfy.
    pub code_challenge: String,
    /// Redirect URI from `/authorize`; `/token` must present the same value.
    pub redirect_uri: String,
    /// Registered client_id from `/authorize`; `/token` verifies the presenter
    /// matches the registrant (OAuth 2.1 §4.1.3 for public clients).
    pub client_id: String,
    expires_at: DateTime<Utc>,
    /// The store's key: the digest of the code, never the code.
    hash: [u8; 32],
}

impl AuthCode {
    fn from_row(hash: [u8; 32], row: AuthCodeRow) -> Self {
        Self {
            identity: GrantIdentity {
                sub: row.user_sub,
                email: row.email,
                groups: row.groups.0,
            },
            code_challenge: row.code_challenge,
            redirect_uri: row.redirect_uri,
            client_id: row.client_id,
            expires_at: row.expires_at,
            hash,
        }
    }

    pub(super) fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    fn row(&self) -> NewAuthCode<'_> {
        NewAuthCode {
            code_hash: &self.hash,
            user_sub: &self.identity.sub,
            email: &self.identity.email,
            groups: &self.identity.groups,
            code_challenge: &self.code_challenge,
            redirect_uri: &self.redirect_uri,
            client_id: &self.client_id,
        }
    }
}

impl AuthCodes {
    /// Production store in the shared state DB (migration 0022 must have run
    /// — `state::connect` does).
    pub fn with_db(pool: PgPool) -> Self {
        Self {
            backend: Backend::Db(pool),
        }
    }

    pub async fn insert(
        &self,
        code: &str,
        identity: GrantIdentity,
        code_challenge: String,
        redirect_uri: String,
        client_id: String,
    ) -> Result<(), StoreError> {
        let entry = AuthCode {
            identity,
            code_challenge,
            redirect_uri,
            client_id,
            expires_at: Utc::now() + CODE_TTL,
            hash: hash_secret(code),
        };
        let inserted = match &self.backend {
            Backend::Db(pool) => bounded(store_code(pool, &entry.row()))
                .await
                .map_err(|_| backend_error("insert"))?,
            Backend::Memory(map) => insert_mem(&mut *map.lock().await, entry),
        };
        if inserted {
            Ok(())
        } else {
            Err(StoreError::StoreFull)
        }
    }

    /// Read a live code without spending it: a redemption checks the client's
    /// request against it, then spends it with
    /// [`RefreshTokens::redeem`](super::RefreshTokens::redeem) or, when it
    /// refuses the request, with [`Self::take`].
    pub async fn find(&self, code: &str) -> Result<Option<AuthCode>, StoreError> {
        let hash = hash_secret(code);
        match &self.backend {
            Backend::Db(pool) => bounded(read_code(pool, &hash))
                .await
                .map(|row| row.map(|row| AuthCode::from_row(hash, row)))
                .map_err(|_| backend_error("read")),
            Backend::Memory(map) => {
                let found = map.lock().await.get(&hash).cloned();
                Ok(found.filter(|code| code.expires_at > Utc::now()))
            }
        }
    }

    /// Remove and return a live code (one-time use). Of two concurrent takes
    /// of one code, at most one gets it.
    pub async fn take(&self, code: &str) -> Result<Option<AuthCode>, StoreError> {
        self.take_hash(hash_secret(code)).await
    }

    async fn take_hash(&self, hash: [u8; 32]) -> Result<Option<AuthCode>, StoreError> {
        match &self.backend {
            Backend::Db(pool) => bounded(take_code(pool, &hash))
                .await
                .map(|row| row.map(|row| AuthCode::from_row(hash, row)))
                .map_err(|_| backend_error("take")),
            Backend::Memory(map) => {
                let taken = map.lock().await.remove(&hash);
                Ok(taken.filter(|code| code.expires_at > Utc::now()))
            }
        }
    }

    /// Whether a redemption can spend a code inside the mint's transaction.
    pub(super) fn in_state_db(&self) -> bool {
        matches!(self.backend, Backend::Db(_))
    }

    /// Spend `code`, read earlier; `false` when it is gone.
    pub(super) async fn take_entry(&self, code: &AuthCode) -> Result<bool, StoreError> {
        Ok(self.take_hash(code.hash).await?.is_some())
    }

    /// Undo [`Self::take_entry`] in memory (tests only). The state DB needs no
    /// such thing: there the failed mint's own transaction rolls it back.
    pub(super) async fn put_back(&self, code: &AuthCode) {
        if let Backend::Memory(map) = &self.backend {
            map.lock().await.insert(code.hash, code.clone());
        }
    }

    /// Remove all expired codes; returns how many. Called periodically by the
    /// auth GC loop; logs its own DB failure.
    pub async fn gc_expired(&self) -> u64 {
        match &self.backend {
            Backend::Db(pool) => bounded_sweep(db::delete_expired_auth_codes(pool))
                .await
                .unwrap_or_else(|_| {
                    backend_error("GC");
                    0
                }),
            Backend::Memory(map) => {
                let mut map = map.lock().await;
                let now = Utc::now();
                let before = map.len();
                map.retain(|_, code| code.expires_at > now);
                (before - map.len()) as u64
            }
        }
    }
}

/// Memory twin of `db::insert_auth_code_capped`: lapsed codes do not count
/// against the cap, so a burst that has since expired never wedges logins.
fn insert_mem(map: &mut HashMap<[u8; 32], AuthCode>, entry: AuthCode) -> bool {
    if map.len() >= AUTH_CODES_MAX_SIZE {
        let now = Utc::now();
        map.retain(|_, code| code.expires_at > now);
    }
    if map.len() >= AUTH_CODES_MAX_SIZE {
        return false;
    }
    map.insert(entry.hash, entry);
    true
}

async fn store_code(pool: &PgPool, code: &NewAuthCode<'_>) -> Result<bool, sqlx::Error> {
    let mut tx = db::begin_for(pool, code.user_sub).await?;
    let cap = AUTH_CODES_MAX_SIZE as i64;
    let stored = db::insert_auth_code_capped(&mut tx, code, CODE_TTL, cap).await?;
    tx.commit().await?;
    Ok(stored)
}

async fn take_code(pool: &PgPool, hash: &[u8]) -> Result<Option<AuthCodeRow>, sqlx::Error> {
    db::take_auth_code(&mut *db::connection(pool).await?, hash).await
}

/// Never from a standby: a code it has not heard of yet is not a spent one.
async fn read_code(pool: &PgPool, hash: &[u8]) -> Result<Option<AuthCodeRow>, sqlx::Error> {
    let mut conn = db::connection(pool).await?;
    sqlx::query_as(
        "SELECT user_sub, email, groups, code_challenge, redirect_uri, client_id, expires_at \
         FROM oauth_auth_codes WHERE code_hash = $1 AND expires_at > now()",
    )
    .bind(hash)
    .fetch_optional(&mut *conn)
    .await
}

/// Logs the failed operation and yields [`StoreError::Backend`]. Deliberately
/// drops the error source: a `sqlx::Error` can render the DSN.
fn backend_error(operation: &'static str) -> StoreError {
    tracing::warn!(operation, "authorization code state-DB call failed");
    StoreError::Backend
}

#[cfg(test)]
#[path = "auth_codes_tests.rs"]
mod tests;
