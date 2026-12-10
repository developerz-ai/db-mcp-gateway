//! The two secrets a pending IdP login needs at `/auth/callback` — the ID
//! token `nonce` and the gateway's own PKCE `code_verifier` — derived from the
//! OIDC `state` under a key every replica shares, instead of being stored. So
//! the state DB row of a pending login (`oauth_pending_flows`) holds neither,
//! and the replica the IdP sends the browser back to recomputes both.
//!
//! The key is itself derived from the session signing key, which replicas must
//! already share for each other's bearers to verify. A verifier is only as
//! secret as that key: knowing `state` alone (it travels through the browser
//! and the IdP) yields nothing.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::digest::Key;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::pkce;

/// Public domain separator, kept stable so pending logins survive upgrades.
const KEY_LABEL: &[u8] = b"db-mcp-gateway/oauth-login-flow/v1";

/// What `/auth/login` or `/authorize` sends the IdP for a login keyed by
/// `state`, and what `/auth/callback` checks the IdP's answer against.
pub struct LoginSecrets {
    pub nonce: String,
    /// 43 base64url characters: inside RFC 7636's verifier charset and length.
    pub idp_verifier: String,
}

impl LoginSecrets {
    /// The S256 challenge for [`Self::idp_verifier`].
    pub fn idp_challenge(&self) -> String {
        pkce::challenge_for(&self.idp_verifier)
    }
}

/// The per-deployment key the login secrets are derived under. `Debug`
/// (in `redaction`) never prints it.
#[derive(Clone)]
pub(super) struct FlowKey(Arc<[u8; 32]>);

impl FlowKey {
    /// The key every replica holding `signing_key` derives alike.
    pub(super) fn from_signing_key(signing_key: &[u8]) -> Self {
        Self(Arc::new(hmac_sha256(signing_key, &[KEY_LABEL])))
    }

    /// A key no other process holds: for the single-process memory store.
    pub(super) fn random() -> Self {
        let seed = [Uuid::new_v4().into_bytes(), Uuid::new_v4().into_bytes()].concat();
        Self(Arc::new(Sha256::digest(&seed).into()))
    }

    pub(super) fn secrets(&self, state: &str) -> LoginSecrets {
        LoginSecrets {
            nonce: self.derive(b"nonce", state),
            idp_verifier: self.derive(b"idp_verifier", state),
        }
    }

    fn derive(&self, purpose: &[u8], state: &str) -> String {
        URL_SAFE_NO_PAD.encode(hmac_sha256(
            self.0.as_slice(),
            &[purpose, b"\0", state.as_bytes()],
        ))
    }
}

/// HMAC-SHA256 (RFC 2104) over the concatenation of `message`.
fn hmac_sha256(key: &[u8], message: &[&[u8]]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new(&block_key(key));
    for part in message {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// `key` as the one full block RFC 2104 makes of any key. `Hmac` would do it,
/// but only through `new_from_slice`, whose error no length of key can cause.
fn block_key(key: &[u8]) -> Key<Hmac<Sha256>> {
    let mut block = Key::<Hmac<Sha256>>::default();
    match block.get_mut(..key.len()) {
        Some(head) => head.copy_from_slice(key),
        None => block[..32].copy_from_slice(&Sha256::digest(key)),
    }
    block
}

#[cfg(test)]
#[path = "login_secrets_tests.rs"]
mod tests;
