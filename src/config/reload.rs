//! SIGHUP config reload (spec 08 §Hot reload): load, validate, and every step
//! boot takes ([`Ready`]), then one swap of each live handle. Any failure
//! before the swap keeps the running config; nothing is half-applied.

use std::path::PathBuf;
use std::sync::Arc;

use arc_swap::ArcSwap;

use crate::audit::stream::StreamSinks;
use crate::auth::ServiceTokenStore;
use crate::authz::PermissionsCache;
use crate::exec::AdapterRegistry;
use crate::state::permissions::PermissionsChange;

use super::ready::with_causes;
use super::{ConfigFile, ConfigLoadError, Ready};

/// The live handles a reload swaps. Clones of the ones `AppState` serves from.
#[derive(Clone, Debug)]
pub struct ReloadTargets {
    pub path: PathBuf,
    pub config: Arc<ArcSwap<ConfigFile>>,
    pub audit_sinks: Arc<ArcSwap<StreamSinks>>,
    pub service_tokens: Arc<ArcSwap<ServiceTokenStore>>,
    pub permissions_cache: PermissionsCache,
    pub adapter_registry: AdapterRegistry,
}

/// Why a reload left the running config in place. `Display` names files,
/// env vars and settings — never a config byte or a secret value.
#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    /// The causes are in the text: it is all the reload logs.
    #[error("{}", with_causes(.0))]
    Load(#[from] ConfigLoadError),
    #[error("`{0}` is fixed at boot; restart the gateway to change it")]
    BootFixed(&'static str),
    #[error("result digest key material changed under an existing ID; use a new key ID")]
    ResultDigestKeyChanged,
    #[error("config load task failed")]
    Join(#[from] tokio::task::JoinError),
}

/// Reload from `targets.path`. On success every handle holds the new config;
/// on error none changed. Returns the number of databases whose pools were
/// retired.
pub async fn reload(targets: &ReloadTargets) -> Result<usize, ReloadError> {
    let result = apply(targets).await;
    let outcome = if result.is_ok() { "ok" } else { "error" };
    metrics::counter!("config_reloads_total", "result" => outcome).increment(1);
    result
}

async fn apply(targets: &ReloadTargets) -> Result<usize, ReloadError> {
    let current = targets.config.load_full();
    let Ready {
        config: new,
        service_tokens,
        // The store it opens is fixed at boot.
        permissions_dsn: _,
        audit_sinks,
    } = load_off_runtime(targets.path.clone(), Arc::clone(&current)).await?;
    if !current
        .logging
        .result_keys
        .retains_key_material(&new.logging.result_keys)
    {
        return Err(ReloadError::ResultDigestKeyChanged);
    }
    let changed = current.changed_databases(&new);

    // Point of no return: nothing below can fail. Tokens go first: a request
    // that sees the new config must not still authenticate a service account
    // the new config removed.
    let new = Arc::new(new);
    targets.service_tokens.store(Arc::new(service_tokens));
    targets.config.store(Arc::clone(&new));
    targets.audit_sinks.store(Arc::new(audit_sinks));
    targets
        .permissions_cache
        .apply(&PermissionsChange::All)
        .await;
    targets.adapter_registry.retire_superseded(&new).await;
    Ok(changed.len())
}

/// Loading reads files (the config, `${FILE:…}` secrets and CAs) with blocking
/// I/O; keep it off the runtime workers.
async fn load_off_runtime(path: PathBuf, current: Arc<ConfigFile>) -> Result<Ready, ReloadError> {
    let load = move || {
        let new = ConfigFile::from_file(&path).map_err(ConfigLoadError::from)?;
        match current.boot_fixed_change(&new) {
            Some(setting) => Err(ReloadError::BootFixed(setting)),
            None => Ok(Ready::of(new)?),
        }
    };
    tokio::task::spawn_blocking(load).await?
}

#[cfg(test)]
#[path = "reload_tests.rs"]
mod tests;
