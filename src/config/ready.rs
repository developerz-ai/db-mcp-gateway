//! What the gateway makes of its config file before it serves from it: the one
//! list of those steps. Boot and a reload serve from what comes out, `--check`
//! reports what is refused, so a step added here is in all three.
//!
//! The constructors it calls are `pub(crate)`, and the binary is a crate of its
//! own: a boot that built one of these beside the list would not compile.

use std::error::Error;

use secrecy::SecretString;
use sqlx::mysql::MySqlConnectOptions;

use crate::audit::stream::{StreamSinks, SyslogTlsError};
use crate::auth::{ServiceTokenError, ServiceTokenStore};

use super::secret::SiteSecretError;
use super::{ConfigFile, ConfigFileError, PermissionsStoreDriver};

/// Why a config is not served from. Each names files, env vars and settings,
/// never a byte of a secret.
#[derive(Debug, thiserror::Error)]
pub enum ConfigLoadError {
    #[error(transparent)]
    File(#[from] ConfigFileError),
    /// Every unresolved reference, from [`ConfigFile::resolve_all_secrets`].
    #[error("{} secret reference(s) did not resolve:\n{}", .0.len(), list_secret_errors(.0))]
    Secrets(Vec<SiteSecretError>),
    #[error("logging.result_digest.keys[{id}]: {message}")]
    ResultDigestKey {
        id: String,
        message: &'static str,
        unresolved: bool,
    },
    // Not "service tokens": before a colon that reads as a key whose value the
    // masker hides, and the start-up log would not say what is wrong.
    #[error("service_accounts")]
    ServiceToken(#[source] ServiceTokenError),
    #[error("permissions store")]
    PermissionsDsn(#[source] PermissionsDsnMissing),
    #[error("permissions store: PERMISSIONS_DB_DSN does not parse as a MySQL URL (value withheld)")]
    PermissionsDsnInvalid,
    #[error("logging.stream[{index}]")]
    StreamSink {
        index: usize,
        #[source]
        source: SyslogTlsError,
    },
}

fn list_secret_errors(errors: &[SiteSecretError]) -> String {
    errors
        .iter()
        .map(|err| format!("  - {err}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// `PERMISSIONS_DB_DSN` is unset (or not UTF-8) with the MySQL store selected.
#[derive(Debug, thiserror::Error)]
#[error("permissions_store.driver = mysql requires PERMISSIONS_DB_DSN env")]
pub struct PermissionsDsnMissing;

impl ConfigLoadError {
    /// One line per mistake, each with its cause.
    pub fn lines(&self) -> Vec<String> {
        match self {
            Self::Secrets(errors) => errors.iter().map(ToString::to_string).collect(),
            other => vec![with_causes(other)],
        }
    }

    /// The config names a secret that is not there, as opposed to one that is
    /// no good.
    pub fn is_unresolved_secret(&self) -> bool {
        matches!(
            self,
            Self::Secrets(_)
                | Self::PermissionsDsn(_)
                | Self::ResultDigestKey {
                    unresolved: true,
                    ..
                }
        )
    }
}

/// `error` and everything it came from, for a reader who gets one text.
pub(super) fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text = format!("{text}: {error}");
        cause = error.source();
    }
    text
}

/// Whether the values behind the secret references are at hand. A CI job
/// checks a config without them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Secrets {
    Resolve,
    /// Leaves out every step that needs a value: the references themselves,
    /// the service tokens and the permissions store's DSN.
    Skip,
}

/// A config and all that is made of it. Take it apart without `..`, so that a
/// field added here cannot be left lying.
#[derive(Debug)]
pub struct Ready {
    pub config: ConfigFile,
    pub service_tokens: ServiceTokenStore,
    /// With `permissions_store.driver: mysql` only.
    pub permissions_dsn: Option<SecretString>,
    pub audit_sinks: StreamSinks,
}

impl Ready {
    /// Every step on `config`, or the first refusal. Reads files, so a caller
    /// that is serving already moves it off the runtime.
    pub fn of(mut config: ConfigFile) -> Result<Self, ConfigLoadError> {
        let (service_tokens, permissions_dsn, audit_sinks) =
            steps(&mut config, Secrets::Resolve, &mut Err)?;
        Ok(Self {
            config,
            service_tokens,
            permissions_dsn,
            audit_sinks,
        })
    }

    /// The config back, with every refusal of every step.
    pub fn check(mut config: ConfigFile, secrets: Secrets) -> (ConfigFile, Vec<ConfigLoadError>) {
        let mut refused = Vec::new();
        let stopped = steps(&mut config, secrets, &mut |error| {
            refused.push(error);
            Ok(())
        });
        refused.extend(stopped.err());
        (config, refused)
    }
}

/// Told of each refusal. An `Err` stops there: a later step may read a file
/// that keeps boot waiting, and the first refusal unsaid.
type Refuse<'a> = &'a mut dyn FnMut(ConfigLoadError) -> Result<(), ConfigLoadError>;

/// The steps, in the order boot reports them. What a refused or skipped one
/// would have made is empty.
fn steps(
    config: &mut ConfigFile,
    secrets: Secrets,
    refuse: Refuse<'_>,
) -> Result<(ServiceTokenStore, Option<SecretString>, StreamSinks), ConfigLoadError> {
    let (service_tokens, permissions_dsn) = match secrets {
        Secrets::Resolve => {
            let unresolved = config.resolve_all_secrets().err();
            let told = unresolved.is_some();
            unresolved.map_or(Ok(()), &mut *refuse)?;
            (
                service_tokens(config, told, refuse)?,
                permissions_dsn(config, refuse)?,
            )
        }
        Secrets::Skip => (ServiceTokenStore::default(), None),
    };
    let audit_sinks = match StreamSinks::from_config(&config.logging.stream) {
        Ok(sinks) => sinks,
        Err(errors) => {
            for (index, source) in errors {
                refuse(ConfigLoadError::StreamSink { index, source })?;
            }
            StreamSinks::default()
        }
    };
    config.logging.result_keys = Default::default();
    if secrets == Secrets::Resolve
        && let Some(digest) = &config.logging.result_digest
    {
        match digest.resolve() {
            Ok(keys) => config.logging.result_keys = keys,
            Err((id, unresolved)) => refuse(ConfigLoadError::ResultDigestKey {
                id: super::shown(id).to_owned(),
                message: if unresolved {
                    "secret reference did not resolve"
                } else {
                    "expected 64 lowercase hexadecimal characters"
                },
                unresolved,
            })?,
        }
    }
    Ok((service_tokens, permissions_dsn, audit_sinks))
}

/// `told`: every token that does not resolve is reported already, by its place.
fn service_tokens(
    config: &ConfigFile,
    told: bool,
    refuse: Refuse<'_>,
) -> Result<ServiceTokenStore, ConfigLoadError> {
    let errors = match ServiceTokenStore::from_config(&config.service_accounts) {
        Ok(store) => return Ok(store),
        Err(errors) => errors,
    };
    for error in errors {
        if !(told && matches!(error, ServiceTokenError::Resolve(..))) {
            refuse(ConfigLoadError::ServiceToken(error))?;
        }
    }
    Ok(ServiceTokenStore::default())
}

fn permissions_dsn(
    config: &ConfigFile,
    refuse: Refuse<'_>,
) -> Result<Option<SecretString>, ConfigLoadError> {
    if config.permissions_store_driver() != PermissionsStoreDriver::Mysql {
        return Ok(None);
    }
    refuse(match std::env::var("PERMISSIONS_DB_DSN") {
        Err(_) => ConfigLoadError::PermissionsDsn(PermissionsDsnMissing),
        // The parser `connect` goes through. Its error may repeat the value.
        Ok(dsn) if dsn.parse::<MySqlConnectOptions>().is_err() => {
            ConfigLoadError::PermissionsDsnInvalid
        }
        Ok(dsn) => return Ok(Some(dsn.into())),
    })?;
    Ok(None)
}

#[cfg(test)]
#[path = "ready_tests.rs"]
mod tests;
