//! Boot wiring, signals, and the background work the server runs alongside.

use tokio_util::sync::CancellationToken;

use db_mcp_gateway::config::reload::ReloadTargets;
use db_mcp_gateway::config::{self, TlsConfig};
use db_mcp_gateway::transport::tls;

mod background;
mod boot;
mod boot_error;
mod logging;
mod memory;
mod metrics;
mod serve;
mod settings;
mod shutdown;
mod state_db;

pub(crate) use background::{
    AuthGcTargets, spawn_audit_pruner, spawn_audit_reaper, spawn_auth_state_gc, spawn_fence_sweeper,
};
pub(crate) use boot::build_app_state;
pub(crate) use boot_error::{OwnDb, boot_db_error, report as report_boot_error};
pub(crate) use logging::{init_logging, spawn_dropped_lines_exporter};
pub(crate) use memory::warn_if_tight as warn_if_memory_is_tight;
pub(crate) use metrics::loaded::{git_sha, record_boot_load};
pub(crate) use metrics::state_pools::spawn_state_pool_sampler;
pub(crate) use metrics::{install_recorder, spawn_listener as spawn_metrics_listener};
pub(crate) use serve::serve;
pub(crate) use settings::Settings;
pub(crate) use shutdown::Shutdown;
pub(crate) use state_db::{connect_budget_from_env, connect_state_db};

/// Cancel `stop` on the first Ctrl-C or (on Unix) SIGTERM, so containers
/// drain cleanly on `docker stop`. `stop` is the token `AppState` carries as
/// `shutdown`: `/healthz` and `/readyz` go 503, k8s pulls the pod out of the
/// Service endpoint set, background loops wind down and the server drains.
///
/// Called first thing in boot: the gateway is PID 1 in its container, and the
/// kernel drops a SIGTERM PID 1 has no handler for. One that arrived while
/// boot waited for the state DB was lost, and the pod then served until the
/// SIGKILL at the end of its grace period, with no drain.
///
/// The SIGTERM handler is registered **synchronously** here so a registration
/// failure surfaces as an `Err` the caller bubbles to `main`, failing boot —
/// serving on while `docker stop` can't drain is a silent violation of the
/// runtime contract (`docs/deployment/quickstart.md`). `tokio::signal::ctrl_c`
/// exposes no separate install step, so its (rare) failure can only be caught
/// when the future is polled; there we log and stall that arm so `select!`
/// still waits for a real signal rather than shutting down spuriously.
pub(crate) fn spawn_shutdown_signal(stop: CancellationToken) -> std::io::Result<()> {
    #[cfg(unix)]
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    tokio::spawn(async move {
        let ctrl_c = async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "failed to install Ctrl-C handler");
                std::future::pending::<()>().await;
            }
        };

        #[cfg(unix)]
        let terminate = async {
            terminate.recv().await;
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = terminate => {},
        }

        tracing::info!("shutdown signal received");
        stop.cancel();
    });
    Ok(())
}

/// The SIGHUPs since [`hangups`]; one that nobody has seen yet is kept.
#[cfg(unix)]
pub(crate) type Hangups = tokio::signal::unix::Signal;
#[cfg(not(unix))]
pub(crate) type Hangups = ();

/// Install the SIGHUP handler, first thing in boot like that for SIGTERM: the
/// config is read before the wait for the state DB, and a change announced
/// during it would be lost. Whether or not TLS is on: SIGHUP's default
/// disposition terminates the process, so with TLS off an operator's
/// `kill -HUP` (the documented reload signal) used to kill the gateway.
#[cfg(unix)]
pub(crate) fn hangups() -> std::io::Result<Hangups> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
}

/// SIGHUP doesn't exist outside Unix; deployment targets are Linux only.
#[cfg(not(unix))]
pub(crate) fn hangups() -> std::io::Result<Hangups> {
    Ok(())
}

/// Spawn the reload loop: on every signal, re-read cert+key (when TLS is on)
/// into the running `RustlsConfig`, then reload the YAML config
/// ([`config::reload::reload`]). Either failure is
/// logged loudly but never crashes the gateway — the previous cert and config
/// keep serving until the next signal succeeds. The loop runs in a detached
/// task until `stop` fires.
#[cfg(unix)]
pub(crate) fn spawn_reload_on_sighup(
    mut hup: Hangups,
    tls_config: TlsConfig,
    rustls: Option<axum_server::tls_rustls::RustlsConfig>,
    reload: ReloadTargets,
    stop: CancellationToken,
) {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = stop.cancelled() => return,
                received = hup.recv() => {
                    if received.is_none() {
                        return;
                    }
                    tracing::info!("SIGHUP received");
                    if let (TlsConfig::Enabled { cert_path, key_path }, Some(rustls)) =
                        (&tls_config, rustls.as_ref())
                    {
                        reload_tls(rustls, cert_path, key_path).await;
                    }
                    reload_config(&reload).await;
                }
            }
        }
    });
}

#[cfg(unix)]
async fn reload_tls(
    rustls: &axum_server::tls_rustls::RustlsConfig,
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) {
    match tls::reload(rustls, cert_path, key_path).await {
        Ok(()) => {
            tracing::info!(cert_path = %cert_path.display(), "TLS certificate reloaded");
            metrics::loaded::record_cert_loaded(cert_path).await;
        }
        Err(error) => tracing::error!(
            %error,
            cert_path = %cert_path.display(),
            "TLS certificate reload failed; keeping previous cert"
        ),
    }
}

async fn reload_config(targets: &ReloadTargets) {
    match config::reload::reload(targets).await {
        Ok(evicted) => {
            tracing::info!(
                path = %targets.path.display(),
                evicted_pools = evicted,
                "config reloaded"
            );
            metrics::preregister::register_targets(&targets.config.load());
            metrics::loaded::record_config_loaded(&targets.path).await;
        }
        // `ReloadError` names files, env vars and settings — never a secret.
        Err(error) => tracing::error!(
            %error,
            path = %targets.path.display(),
            "config reload failed; keeping previous config"
        ),
    }
}

#[cfg(not(unix))]
pub(crate) fn spawn_reload_on_sighup(
    _hup: Hangups,
    _tls_config: TlsConfig,
    _rustls: Option<axum_server::tls_rustls::RustlsConfig>,
    _reload: ReloadTargets,
    _stop: CancellationToken,
) {
}

#[cfg(all(test, unix))]
mod sighup_tests;
