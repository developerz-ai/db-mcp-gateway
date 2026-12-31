use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use secrecy::ExposeSecret;
use serde::Deserialize;
use zeroize::Zeroizing;

use super::Password;
use crate::config::shown::looks_like_credential;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResultDigestConfig {
    active_key_id: Option<String>,
    #[serde(default)]
    keys: BTreeMap<String, Password>,
}

type Key = Zeroizing<[u8; 32]>;

#[derive(Clone, Default)]
pub(crate) struct Keyring(Arc<Resolved>);

#[derive(Default)]
struct Resolved {
    active: Option<String>,
    keys: BTreeMap<String, Key>,
}

impl fmt::Debug for Keyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Keyring([redacted])")
    }
}

impl Keyring {
    pub(crate) fn active(&self) -> Option<(&str, &[u8; 32])> {
        let id = self.0.active.as_deref()?;
        self.get(id).map(|key| (id, key))
    }

    pub(crate) fn get(&self, id: &str) -> Option<&[u8; 32]> {
        self.0.keys.get(id).map(std::ops::Deref::deref)
    }

    pub(crate) fn retains_key_material(&self, next: &Self) -> bool {
        self.0.keys.iter().all(|(id, key)| {
            next.get(id)
                .is_none_or(|replacement| crate::auth::pkce::ct_eq(&key[..], replacement))
        })
    }
}

impl ResultDigestConfig {
    pub fn references(&self) -> impl Iterator<Item = (&str, &Password)> {
        self.keys.iter().map(|(id, secret)| (id.as_str(), secret))
    }

    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.keys.len() > 32 {
            return Err("at most 32 result digest keys are supported");
        }
        if self.keys.keys().chain(self.active_key_id.iter()).any(|id| {
            !(1..=64).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        }) {
            return Err("key IDs must be 1 to 64 ASCII letters, digits, underscores or hyphens");
        }
        if self
            .keys
            .keys()
            .chain(self.active_key_id.iter())
            .any(|id| looks_like_credential(id))
        {
            return Err("result digest key IDs must not look like credentials");
        }
        if self
            .active_key_id
            .as_ref()
            .is_some_and(|id| !self.keys.contains_key(id))
        {
            return Err("active_key_id must name a key in keys");
        }
        if self
            .keys
            .values()
            .any(|key| !matches!(key, Password::EnvVar(_) | Password::File(_)))
        {
            return Err("result digest keys require ENV or FILE references");
        }
        Ok(())
    }

    pub(crate) fn resolve<E>(
        &self,
        mut refuse: impl FnMut(&str, bool) -> Result<(), E>,
    ) -> Result<Keyring, E> {
        let mut keys = BTreeMap::new();
        let mut refused = false;
        for (id, reference) in self.references() {
            let key = reference
                .resolve()
                .map_err(|_| true)
                .and_then(|secret| decode(secret.expose_secret().as_bytes()).ok_or(false));
            match key {
                Ok(key) => {
                    keys.insert(id.to_owned(), key);
                }
                Err(unresolved) => {
                    refuse(id, unresolved)?;
                    refused = true;
                }
            }
        }
        if refused {
            return Ok(Keyring::default());
        }
        Ok(Keyring(Arc::new(Resolved {
            active: self.active_key_id.clone(),
            keys,
        })))
    }
}

fn decode(bytes: &[u8]) -> Option<Key> {
    if bytes.len() != 64 {
        return None;
    }
    let nibble = |b| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut key = Zeroizing::new([0; 32]);
    let (pairs, _) = bytes.as_chunks::<2>();
    for (out, &[high, low]) in key.iter_mut().zip(pairs) {
        *out = nibble(high)? << 4 | nibble(low)?;
    }
    Some(key)
}
