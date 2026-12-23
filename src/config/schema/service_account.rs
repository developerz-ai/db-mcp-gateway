//! `service_accounts[]` as written: `token:` xor a non-empty `tokens:`.

use serde::Deserialize;

use super::super::secret::Password;
use super::super::shown::looks_like_credential;
use super::ServiceAccount;

/// Converted by [`ServiceAccountSpec::into_account`] at the parse edge rather
/// than through `serde(try_from)`: a deserialize error is reduced to its
/// location (the parser never echoes config text), which would drop the rule
/// the operator broke.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ServiceAccountSpec {
    name: String,
    group: String,
    #[serde(default)]
    token: Option<Password>,
    #[serde(default)]
    tokens: Option<Vec<Password>>,
    #[serde(default)]
    max_concurrent_requests: Option<u32>,
    #[serde(default)]
    require_upstream: bool,
}

impl ServiceAccountSpec {
    /// The account, or the shape rule it breaks. Its name is not in the
    /// message: nothing has checked it yet, and a token pasted under `name:`
    /// is the very mistake that leaves `token:` out.
    pub(crate) fn into_account(self) -> Result<ServiceAccount, String> {
        let tokens = match (self.token, self.tokens) {
            (Some(token), None) => vec![token],
            (None, Some(tokens)) if !tokens.is_empty() => tokens,
            (None, Some(_)) => return Err("`tokens:` must list at least one token".into()),
            (Some(_), Some(_)) => return Err("set `token:` or `tokens:`, not both".into()),
            (None, None) => return Err("`token:` (or `tokens:`) is required".into()),
        };
        Ok(ServiceAccount {
            name: self.name,
            // As `permissions:` group names are, so the two still compare equal.
            group: self.group.trim().to_string(),
            tokens,
            max_concurrent_requests: self.max_concurrent_requests,
            require_upstream: self.require_upstream,
        })
    }
}

impl ServiceAccount {
    /// What a message calls the account at `index`: its name, once that has
    /// the shape of one, or the index.
    pub fn label(&self, index: usize) -> String {
        if is_service_name(&self.name) && !looks_like_credential(&self.name) {
            self.name.clone()
        } else {
            index.to_string()
        }
    }
}

/// Service-account names land in audit fields (`service:<name>` sub,
/// `<name>@service-accounts.invalid` email), so keep them DNS-label-shaped:
/// lowercase alphanumerics and dashes, starting with an alphanumeric, 63 max.
/// Anything fancier buys nothing and makes audit queries messier.
pub(crate) fn is_service_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    name.len() <= 63 && name.starts_with(plain) && name.chars().all(|c| plain(c) || c == '-')
}
