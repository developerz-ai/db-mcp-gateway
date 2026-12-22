//! Secret references in YAML config.
//!
//! Deliberately `Deserialize`-only: a `Password` MUST NOT round-trip back out
//! to a client response. Serializing it would defeat the whole point of having
//! credentials in this binary. Anything that goes over the wire uses
//! credential-free view types (see e.g. `tools::list_servers::SafeServerView`).
//!
//! Resolution happens twice: once at boot so an unresolvable ref fails fast,
//! and again when a pool opens lazily, so rotating a file-mounted secret does
//! not need a restart. Use [`Password::resolve`] on the boot path and
//! [`Password::resolve_async`] on the request path — the latter keeps a slow
//! secret mount from parking a runtime worker thread.
//!
//! Reference syntax:
//!
//! - `${ENV:NAME}`  — value from the process environment
//! - `${FILE:/path}` — value read from a file (sealed-secret mount, ConfigMap, etc.)
//! - `vault:…`, `aws-sm:…`, `gcp-sm:…` — recognised but not implemented; the
//!   gateway aborts at boot rather than silently failing on first DB connect.
//! - any other string — taken as an inline literal (dev/test only).
//!
//! Any `${…}` payload that isn't `ENV:` or `FILE:` is rejected at parse time
//! so footguns like `${OLD_VAR_NAME}` (legacy syntax) don't silently become a
//! literal password.

use std::path::{Path, PathBuf};

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use zeroize::Zeroizing;

use super::shown::{Name, path_name, shown};

/// A secret reference as written in YAML. The variant tells us where the real
/// value lives; we resolve eagerly at startup.
///
/// `Debug` is hand-rolled to redact `Literal` plaintext — a derived `Debug`
/// would print the password verbatim, violating the no-creds-in-logs rule.
/// `EnvVar` / `File` / `SecretBackend` carry only references (env var names,
/// file paths, vault paths) which are safe to print and useful for diagnostics.
///
/// No `PartialEq`/`Eq`: `SecretString` deliberately omits them so passwords are
/// never compared with `==` (non-constant-time, easy to leak). Tests match on
/// the variant and compare the exposed inner explicitly.
#[derive(Clone)]
pub enum Password {
    /// Literal value inline in the YAML, held in a `SecretString` so it zeroes
    /// on drop and can't be `Debug`-printed in the clear. Rejected in
    /// `env: production` by `Config::validate` (lands with issue #16's full
    /// validator).
    Literal(SecretString),
    /// `${ENV:VAR_NAME}` — resolve from process env at startup.
    EnvVar(String),
    /// `${FILE:/run/secrets/foo}` — read from a file at startup. Trailing
    /// newlines are stripped (sealed-secrets / `printf > foo` both add one).
    File(PathBuf),
    /// `vault:secret/path`, `aws-sm:arn:...`, `gcp-sm:projects/...` — recognised
    /// schemes; backend resolution is not implemented in this build and the
    /// gateway aborts at startup rather than failing later.
    SecretBackend { scheme: String, reference: String },
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Password::Literal(_) => f.write_str("Literal(<redacted>)"),
            Password::EnvVar(name) => f.debug_tuple("EnvVar").field(name).finish(),
            Password::File(path) => f.debug_tuple("File").field(path).finish(),
            Password::SecretBackend { scheme, reference } => f
                .debug_struct("SecretBackend")
                .field("scheme", scheme)
                .field("reference", reference)
                .finish(),
        }
    }
}

impl<'de> Deserialize<'de> for Password {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Password::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// What can go wrong with a secret reference: at parse time (bad shape) or
/// at resolve time (env unset, file missing, backend not implemented).
///
/// `Display` carries the *reference* (env var name, file path), never the
/// resolved value, and not a reference that is a credential itself
/// (`${ENV:<token>}`, a token under `token_file:`).
#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    // No payload: a typo like `${hunter2}` would otherwise echo the
    // (likely-literal) plaintext into a boot error / log, breaking the
    // no-secrets-in-errors invariant. Operators get the shape-hint they need
    // from the message; the actual offending bytes stay inside the config.
    #[error("malformed secret reference: expected `${{ENV:NAME}}` or `${{FILE:/path}}`")]
    Malformed,

    /// Unset and set-but-empty share a variant: both leave the ref
    /// unresolved, and the request path already maps this variant to its
    /// stable `PasswordUnresolved` shape.
    #[error("env var {} referenced in config is unset or empty in process environment", Name(.0))]
    EnvNotSet(String),

    #[error("env var {} referenced in config holds an invalid UTF-8 value", Name(.0))]
    EnvNotUtf8(String),

    /// Names the cause too: "no such file" is a mount that is not there yet,
    /// "permission denied" one that is there for another user.
    #[error("secret file {} referenced in config could not be read: {source}", path_name(.path))]
    FileUnreadable {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("secret file {} referenced in config is empty", path_name(.0))]
    FileEmpty(PathBuf),

    #[error("secret backend `{0}` is not implemented in this build")]
    BackendNotImplemented(String),
}

/// Where a secret reference sits in the config: names the server, database
/// and tier (or the service account), never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSite {
    /// `servers[].databases[].password` — the read tier's role.
    ReadPassword { server: String, database: String },
    /// `servers[].databases[].write_password` — the write tier's role.
    WritePassword { server: String, database: String },
    /// `servers[].kubernetes.token_file`: the gateway's own cluster token.
    ClusterToken { server: String },
    /// `service_accounts[].token` / `tokens[index]`.
    ServiceToken { account: String, index: usize },
}

impl std::fmt::Display for SecretSite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ReadPassword { server, database } => write!(
                f,
                "servers[{}].databases[{}].password (read tier)",
                shown(server),
                shown(database)
            ),
            Self::WritePassword { server, database } => write!(
                f,
                "servers[{}].databases[{}].write_password (write tier)",
                shown(server),
                shown(database)
            ),
            Self::ClusterToken { server } => {
                write!(f, "servers[{}].kubernetes.token_file", shown(server))
            }
            Self::ServiceToken { account, index } => {
                write!(f, "service_accounts[{account}].tokens[{index}]")
            }
        }
    }
}

/// A [`SecretError`] with the [`SecretSite`] it came from.
#[derive(Debug, thiserror::Error)]
#[error("{site}: {error}")]
pub struct SiteSecretError {
    pub site: SecretSite,
    pub error: SecretError,
}

impl Password {
    /// Parse a raw YAML string into a `Password`. Fails closed: any `${…}`
    /// payload that isn't `ENV:` or `FILE:` is rejected so legacy / typo
    /// references don't silently become literal passwords.
    pub fn parse(s: &str) -> Result<Self, SecretError> {
        if let Some(inner) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
            if let Some(name) = inner.strip_prefix("ENV:") {
                if name.is_empty() {
                    return Err(SecretError::Malformed);
                }
                return Ok(Password::EnvVar(name.to_string()));
            }
            if let Some(path) = inner.strip_prefix("FILE:") {
                if path.is_empty() {
                    return Err(SecretError::Malformed);
                }
                return Ok(Password::File(PathBuf::from(path)));
            }
            return Err(SecretError::Malformed);
        }
        if let Some((scheme, reference)) = s.split_once(':') {
            // Only treat as a backend reference when the scheme is recognised.
            // A bare colon in a literal password (e.g. "abc:123") stays literal.
            match scheme {
                "vault" | "aws-sm" | "gcp-sm" => {
                    return Ok(Password::SecretBackend {
                        scheme: scheme.to_string(),
                        reference: reference.to_string(),
                    });
                }
                _ => {}
            }
        }
        Ok(Password::Literal(SecretString::from(s)))
    }

    /// A literal that holds a reference (`${ENV:PW} `, `pg-${ENV:PW}`, a lost
    /// brace): almost surely meant as one, and used as the password, spelled
    /// as it stands.
    pub fn is_broken_reference(&self) -> bool {
        let Password::Literal(text) = self else {
            return false;
        };
        let text = text.expose_secret();
        text.contains("${ENV:") || text.contains("${FILE:")
    }

    /// Resolve the reference to a plaintext password.
    ///
    /// Called both at boot (`config::validate_secrets`) to fail fast and
    /// again at pool-open time so credential rotation through file mounts
    /// works without a restart. The returned `SecretString` zeroes its heap
    /// buffer on drop and refuses to `Debug`-print in the clear; callers
    /// expose `&str` only at the driver boundary (`PgConnectOptions::password`,
    /// mongo's `Credential`). It is never logged, never stored, never sent to a
    /// client.
    pub fn resolve(&self) -> Result<SecretString, SecretError> {
        match self {
            Password::Literal(s) => Ok(s.clone()),
            Password::EnvVar(name) => match std::env::var(name) {
                // Spec 08: an empty ref aborts boot like an unset one — an
                // empty password would otherwise reach the driver. Unlike a
                // `${FILE:…}` value it is not trimmed: the environment holds
                // the credential byte for byte.
                Ok(v) if v.is_empty() => Err(SecretError::EnvNotSet(name.clone())),
                Ok(v) => Ok(SecretString::from(v)),
                Err(std::env::VarError::NotPresent) => Err(SecretError::EnvNotSet(name.clone())),
                Err(std::env::VarError::NotUnicode(_)) => {
                    Err(SecretError::EnvNotUtf8(name.clone()))
                }
            },
            Password::File(path) => {
                // Read into a `Zeroizing` buffer so the full file contents —
                // including any trailing bytes we trim away — are wiped from
                // the heap on drop, not just the trimmed secret we hand back.
                let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|source| {
                    SecretError::FileUnreadable {
                        path: path.clone(),
                        source,
                    }
                })?);
                Self::secret_from_file_contents(&raw, path)
            }
            Password::SecretBackend { scheme, .. } => {
                Err(SecretError::BackendNotImplemented(scheme.clone()))
            }
        }
    }

    /// Async twin of [`Self::resolve`], for callers on the request path.
    ///
    /// Only the `File` variant differs: [`Self::resolve`] reads it with
    /// `std::fs`, which parks the whole runtime worker thread for the duration
    /// of the syscall. Pools open lazily on the first request to a database
    /// (`PgAdapter::open` → `resolve_password`), so that blocking read sits on
    /// an async task — and a slow or hung secret mount (NFS, a CSI driver
    /// re-materializing a rotated secret) stalls every other task scheduled on
    /// that worker, not just this one (#136). The other variants touch no
    /// filesystem — `EnvVar` reads process memory — so they delegate.
    pub async fn resolve_async(&self) -> Result<SecretString, SecretError> {
        let Password::File(path) = self else {
            return self.resolve();
        };
        let raw = Zeroizing::new(tokio::fs::read_to_string(path).await.map_err(|source| {
            SecretError::FileUnreadable {
                path: path.clone(),
                source,
            }
        })?);
        Self::secret_from_file_contents(&raw, path)
    }

    /// Shared tail of both read paths, so the trimming and empty-file rules
    /// can't drift between them.
    fn secret_from_file_contents(raw: &str, path: &Path) -> Result<SecretString, SecretError> {
        // Sealed-secrets / `printf > file` / editors all leave a trailing
        // newline — strip CR/LF on both ends but preserve anything an operator
        // might have meaningfully padded with.
        let trimmed = raw.trim_end_matches(['\n', '\r']);
        if trimmed.is_empty() {
            return Err(SecretError::FileEmpty(path.to_path_buf()));
        }
        Ok(SecretString::from(trimmed))
    }
}

#[cfg(test)]
mod tests;
