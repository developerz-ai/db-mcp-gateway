//! Load + validate the gateway's YAML config (spec 08). Every section, and
//! the top level itself, denies unknown keys: a misspelled section name fails
//! boot instead of being silently ignored. OIDC and listener settings are
//! env-driven (`AuthConfig`, `Config`), not YAML.

use std::path::Path;

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;

use super::schema::{Grant, GrantScope, LoggingBlock, Permission, Server, ServiceAccount, Subject};
use super::secret::SecretError;
use super::shown_path;
use outline::Outline;
use raw::RawConfigFile;

pub use admin::{AdminConfig, AdminGroup};
pub use error::ConfigFileError;
pub use gateway::{Environment, GatewayBlock};

mod admin;
mod cluster;
mod error;
mod faults;
mod gateway;
mod limits;
mod outline;
mod parse_detail;
mod raw;
mod reload_diff;
mod roles;
mod secret_refs;
mod service_accounts;
mod targets;
mod validate;
mod validate_profiles;
mod write_tier;

#[derive(Debug, Clone)]
pub struct ConfigFile {
    /// `env: production` rejects inline literal secrets. Absent → development.
    pub gateway: GatewayBlock,
    pub servers: Vec<Server>,
    pub permissions: Vec<Permission>,
    pub permissions_revision: String,
    /// Spec 12 §"Admin API". Belt-and-suspenders for YAML-only installs.
    pub admin: AdminConfig,
    /// Spec 12 §"Storage backends" (#59). Absent → use the state DB
    /// (Postgres) as the permissions store too — the default. Present
    /// with `driver: mysql` connects to a separate mysql pool via
    /// `PERMISSIONS_DB_DSN` env; `driver: none` runs YAML-only. The state
    /// DB itself (sessions, audit rows) stays Postgres regardless. Read it
    /// through [`ConfigFile::permissions_store_driver`].
    pub permissions_store: Option<PermissionsStoreBlock>,
    /// Headless service identities (spec 14). Absent → no static bearer
    /// token is accepted; the OIDC session path is the only way in.
    pub service_accounts: Vec<ServiceAccount>,
    /// Spec 07 §Storage. Absent → no stream sinks, the pre-#218 behavior.
    pub logging: LoggingBlock,
}

impl ConfigFile {
    /// Fingerprint only normalized policy, in source order.
    pub fn fingerprint_permissions(permissions: &[Permission]) -> String {
        use serde_json::json;
        use sha2::{Digest, Sha256};

        let policy: Vec<_> = permissions.iter().map(|p| {
            let kind = if p.group().is_some() { "group" } else { "user" };
            let grants: Vec<_> = p.grants.iter().map(|g| {
                let except: Vec<_> = g.except.iter().map(|name| super::shown(name)).collect();
                let scope = match &g.scope {
                    None => serde_json::Value::Null,
                    Some(GrantScope::ClusterWide) => json!("cluster_wide"),
                    Some(GrantScope::Namespaces(names)) => {
                        json!({"namespaces":names.iter().map(|name| super::shown(name)).collect::<Vec<_>>()})
                    }
                };
                let mut grant = json!([super::shown(&g.server), super::shown(&g.database), g.action.as_str(),
                    g.constraints.require_reason, g.constraints.row_limit,
                    g.constraints.statement_timeout_ms, except, scope, g.expires_at]);
                let patterns = g.constraints.reason_patterns.sources();
                if !g.constraints.reason_patterns.is_empty() && let Some(fields) = grant.as_array_mut() {
                    fields.push(json!(patterns.collect::<Vec<_>>()));
                }
                grant
            }).collect();
            json!([kind, super::shown(p.subject.name()), grants])
        }).collect();
        let bytes = json!(["yaml-permissions-v1", policy]).to_string();
        let hex: String = Sha256::digest(bytes.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!("v1:{hex}")
    }
}

/// Permissions storage backend selection. The DSN is **not** in YAML — it
/// reads from `PERMISSIONS_DB_DSN` at startup, matching how `STATE_DB_URL`
/// works. Keeping connection strings out of YAML keeps secrets out of the
/// committed config and out of the boot-trace logs.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionsStoreBlock {
    pub driver: PermissionsStoreDriver,
}

/// Where DB grants come from. Spec 12 §"Storage backends" explicitly
/// excludes mongo (flexible schema is a liability for an authz store).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PermissionsStoreDriver {
    Pg,
    Mysql,
    /// YAML-only: grants come from `permissions:` alone and no store is ever
    /// read. YAML `driver: none`.
    #[serde(rename = "none")]
    YamlOnly,
}

/// Parser options for every config parse in this module.
///
/// `serde-saphyr` defaults `with_snippet` to `true`, which wraps a failure in a
/// rustc-style window of the surrounding source. For a config file that is
/// mostly credentials, that turns any parse error into a credential disclosure:
/// a type error on one line drags its *neighbours* into the error value, and
/// from there into whatever walks the `source` chain. Disabling it keeps the
/// secret out of the error in the first place, which is stronger than redacting
/// it afterwards — there is nothing to forget to redact.
///
/// `location()` is unaffected, so operators still get `:line:column`.
///
/// Public so every module that parses config YAML (the schema's own tests,
/// the `config_info` hash) reaches for the same options rather than the leaky
/// default — see the note on `from_yaml_str`.
pub fn non_leaking_options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        with_snippet: false,
    }
}

impl ConfigFile {
    /// The permissions store this config selects; an absent block is the
    /// state DB (`Pg`), the default since #59.
    pub fn permissions_store_driver(&self) -> PermissionsStoreDriver {
        self.permissions_store
            .as_ref()
            .map_or(PermissionsStoreDriver::Pg, |store| store.driver)
    }

    /// What boot makes of `raw`, for in-src tests.
    #[cfg(test)]
    pub fn load_yaml_str(raw: &str) -> Result<Self, crate::config::ConfigLoadError> {
        crate::config::Ready::of(Self::from_yaml_str(raw)?).map(|ready| ready.config)
    }

    /// Parse + structural validation only. **Does not resolve secrets** —
    /// the returned `ConfigFile` will silently carry unresolved `${ENV:…}` /
    /// `${FILE:…}` references. To serve from it, make it a
    /// [`Ready`](crate::config::Ready) first; alone it is for tests and
    /// config-inspection tooling that intentionally want to look at the parsed
    /// structure without touching the host environment.
    ///
    /// Two things are no failure and only logged, since neither may keep a
    /// gateway from starting: a mistake 2.x has always booted with
    /// ([`ConfigFileError::Deprecated`]), and a grant that has expired.
    pub fn from_file(path: &Path) -> Result<Self, ConfigFileError> {
        let (config, deprecated) = Self::check_file(path)?;
        for warning in deprecated {
            tracing::warn!("{warning}");
        }
        for warning in config.expired_grants(Utc::now()) {
            tracing::warn!(path = shown_path(path), "{warning}");
        }
        Ok(config)
    }

    /// [`Self::from_file`] for `--check`: logs nothing, and returns what 3.0
    /// will refuse next to the config.
    pub fn check_file(path: &Path) -> Result<(Self, Vec<ConfigFileError>), ConfigFileError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigFileError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        Self::check_text(&text, path)
    }

    /// [`Self::check_file`] for a file already read. Every failure names
    /// `path` and the line and column of what it is about.
    pub fn check_text(
        text: &str,
        path: &Path,
    ) -> Result<(Self, Vec<ConfigFileError>), ConfigFileError> {
        Self::parse(text, Some(path))
    }

    /// Every YAML grant with where it stands, `permissions[0].grants[2]`, and
    /// whose it is.
    pub fn yaml_grants(&self) -> impl Iterator<Item = (String, &Subject, &Grant)> {
        let blocks = self.permissions.iter().enumerate();
        blocks.flat_map(|(at, block)| {
            let grants = block.grants.iter().enumerate();
            grants.map(move |(index, grant)| {
                let entry = format!("permissions[{at}].grants[{index}]");
                (entry, &block.subject, grant)
            })
        })
    }

    /// One line per YAML grant that gives nothing any more at `now`.
    pub fn expired_grants(&self, now: DateTime<Utc>) -> Vec<String> {
        self.yaml_grants()
            .filter(|(_, _, grant)| !grant.is_live_at(now))
            .filter_map(|(entry, subject, grant)| {
                Some(format!(
                    "{entry}: permission {subject} `{}` grant on {} expired at {} and gives \
                     nothing; remove it or renew its `expires_at`",
                    grant.action.as_str(),
                    grant.target(),
                    grant.expires_at?.to_rfc3339_opts(SecondsFormat::Secs, true),
                ))
            })
            .collect()
    }

    /// [`Self::from_file`] for YAML that is in no file: its failures carry no
    /// position, and nothing is logged.
    pub fn from_yaml_str(raw: &str) -> Result<Self, ConfigFileError> {
        Self::parse(raw, None).map(|(config, _)| config)
    }

    /// The single place config YAML is parsed. Any new parse site must go
    /// through [`non_leaking_options`] too — `serde_saphyr::from_str` defaults
    /// to attaching source snippets, which on this file means credentials.
    fn parse(
        text: &str,
        file: Option<&Path>,
    ) -> Result<(Self, Vec<ConfigFileError>), ConfigFileError> {
        let raw: RawConfigFile = serde_saphyr::from_str_with_options(text, non_leaking_options())
            .map_err(|source| {
            let path = file.unwrap_or(Path::new("<inline>")).to_path_buf();
            ConfigFileError::parse_from(path, source)
        })?;
        let outline = Outline::read(text);
        let config = raw
            .into_config()
            .map_err(|faults| faults.into_error(file, &outline))?;
        let deprecated = config.faults(&outline).finish(file, &outline)?;
        Ok((config, deprecated))
    }

    /// The first secret reference that does not resolve, as its typed error;
    /// [`Self::resolve_all_secrets`] is what boot and a reload report from.
    ///
    /// Idempotent and side-effect-free against the config — the resolved
    /// plaintext is dropped immediately. Pool open re-resolves so file
    /// rotation still works without a restart.
    pub fn resolve_secrets(&self) -> Result<(), SecretError> {
        match self.secret_errors().into_iter().next() {
            Some(first) => Err(first.error),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests;
