//! db-mcp-gateway — entry point: logging, config, signals, graceful shutdown.
//! Every other mode (`--check`, `--healthcheck`, the operator subcommands) is
//! dispatched to `cli` before any of that starts.

// Only tests need any: they set environment variables and raise signals.
#![cfg_attr(not(test), forbid(unsafe_code))]

mod cli;
mod sentry_scrub;
mod startup;

use std::path::Path;
use std::process::ExitCode;

use clap::Parser;
use db_mcp_gateway::auth::AuthConfig;
use db_mcp_gateway::config::{Config, ConfigFile, Ready};
use db_mcp_gateway::state;
use db_mcp_gateway::transport::tls;
use tracing_appender::non_blocking::ErrorCounter;

use startup::{
    AuthGcTargets, OwnDb, Settings, Shutdown, boot_db_error, build_app_state, connect_state_db,
    init_logging, install_recorder, report_boot_error, serve, spawn_audit_pruner,
    spawn_audit_reaper, spawn_auth_state_gc, spawn_dropped_lines_exporter, spawn_fence_sweeper,
    spawn_metrics_listener, spawn_shutdown_signal,
};

fn main() -> ExitCode {
    // Parsed before Sentry and the runtime: a CLI run (`--check`, `login`, …)
    // is a short-lived tool that must not open an error stream or a log sink.
    let config_path = match cli::Cli::parse().into_action() {
        Ok(cli::Action::Serve(path)) => path,
        Ok(cli::Action::Tool(tool)) => return cli::run(tool),
        Err(err) => return cli::fail(&err),
    };
    // Bound here so the non-blocking log queue drains last, after the record
    // of a failed boot — see `init_logging`.
    let (_log_guard, dropped_log_lines) = match init_logging() {
        Ok(logging) => logging,
        Err(err) => {
            eprintln!("error: could not start logging: {err:#}");
            return ExitCode::FAILURE;
        }
    };
    match start(&config_path, dropped_log_lines) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report_boot_error(&err, &config_path);
            ExitCode::FAILURE
        }
    }
}

fn start(config_path: &Path, dropped_log_lines: ErrorCounter) -> anyhow::Result<()> {
    // GlitchTip/Sentry initializes before the tokio runtime exists, so a
    // panic during runtime construction or `run()` is still captured. The guard
    // flushes its send queue on drop — bind it to a named local (never `let _ = …`)
    // so it outlives every path through here, including the `Err` returns
    // and those inside `block_on` (drop runs after `block_on` resolves → 2s flush).
    // CLAUDE.md non-negotiable #1: every outgoing event is credential-scrubbed
    // via the before_send hook in `sentry_scrub`. `init` compiles the scrubber's
    // patterns up front (`scrub::shared`) and fails if this build's `regex` features don't cover
    // them — refuse to boot rather than open an event stream that cannot scrub.
    // `ScrubberError` already names the pattern and the fix, so it needs no
    // context added here.
    let _sentry_guard = sentry_scrub::init()?;

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        // Thread-init/resource failures (rare) land here. The sentry client is
        // already initialized above, so route the builder error through the same
        // capture path as `run()` below instead of `?`-returning past it.
        Err(err) => {
            sentry::capture_error(&err);
            return Err(err.into());
        }
    };
    let shutdown = Shutdown::default();
    let result = runtime.block_on(run(config_path, dropped_log_lines, &shutdown));

    // `run()` returns `Err` for config-load / DB-connect / bind failures. Those
    // are normal returns, not panics, so the sentry `panic` integration never
    // sees them — without this capture they'd reach the log and never GlitchTip.
    // `anyhow::Error` is `AsRef<dyn StdError>`; the scrubber strips any
    // credential before the event ships (CLAUDE.md non-negotiable #1). The guard
    // flushes on drop.
    if let Err(ref err) = result {
        // `anyhow::Error` has two `AsRef<dyn StdError>` impls (± Send+Sync);
        // bind to the concrete trait object so `capture_error`'s `E` resolves.
        let err_ref: &(dyn std::error::Error + Send + Sync + 'static) = err.as_ref();
        sentry::capture_error(err_ref);
    }
    shutdown.end(runtime);
    result
}

async fn run(
    config_path: &Path,
    dropped_log_lines: ErrorCounter,
    shutdown: &Shutdown,
) -> anyhow::Result<()> {
    spawn_shutdown_signal(shutdown.stop.clone())?;
    let hangups = startup::hangups()?;

    // rustls 0.23 needs an explicit CryptoProvider; install before any TLS
    // path touches `RustlsConfig` (issue #12).
    tls::install_crypto_provider();

    // Spec 05 §"resolved at config load": parse, validate (every error at
    // once), and make of it all that is served from. `Ready` has the steps, as
    // a reload and `--check` take them: every ${ENV:…} / ${FILE:…} ref resolves,
    // every service token is usable (spec 14), every sink has its CA. A boot
    // abort is a clearer operator signal than the first call failing.
    let ready = Ready::of(ConfigFile::from_file(config_path)?)?;
    let config_file = &ready.config;
    tracing::info!(
        path = %config_path.display(),
        servers = config_file.servers.len(),
        permissions = config_file.permissions.len(),
        "config loaded; all secret refs resolved"
    );
    warn_unverified_target_tls(config_file);
    if !config_file.service_accounts.is_empty() {
        tracing::info!(
            service_accounts = config_file.service_accounts.len(),
            "service tokens resolved"
        );
    }

    let config = Config::from_env()?;
    startup::warn_if_memory_is_tight(config.answer_memory_bytes);
    let auth_config = AuthConfig::from_env()?;
    auth_config.check_bind(config.bind)?;
    let settings = Settings::read(&config).await?;

    // Install the Prometheus recorder before anything starts emitting metrics.
    // `install_recorder` registers a process-wide global — tests bootstrap
    // with no recorder for that reason.
    let metrics_handle = install_recorder(shutdown.finished.clone())?;
    spawn_metrics_listener(
        config.metrics_bind,
        metrics_handle,
        shutdown.finished.clone(),
    )
    .await?;
    spawn_dropped_lines_exporter(dropped_log_lines, shutdown.finished.clone());
    startup::record_boot_load(config_path, &config.tls).await;

    // The longest wait of boot: a signal ends it, and Postgres undoes a
    // migration it cuts. One that comes later finds `serve` watching the same
    // token: a migration of the MySQL store must not be cut, MySQL undoes none.
    let state_db = tokio::select! {
        connected = connect_state_db(&config) => connected?,
        () = shutdown.stop.cancelled() => {
            tracing::info!("stopped before the state DB was ready; nothing to drain");
            return Ok(());
        }
    };
    // The sweeps get their own two connections, so that a long one never
    // holds a connection a request is waiting on.
    let background_db = state::connect_background(&config.state_db.url)
        .await
        .map_err(|err| boot_db_error(OwnDb::StateBackground, err))?;
    let login = settings.login.clone();
    let app_state =
        build_app_state(ready, &config, auth_config, login, shutdown, &state_db).await?;

    spawn_audit_pruner(
        background_db.clone(),
        config.audit_retention_days,
        shutdown.stop.clone(),
    );
    spawn_fence_sweeper(background_db.clone(), shutdown.stop.clone());
    spawn_audit_reaper(
        background_db.clone(),
        app_state.mcp.audit_sinks.clone(),
        app_state.mcp.detached.clone(),
        shutdown.stop.clone(),
    );
    startup::spawn_state_pool_sampler(
        "background",
        background_db.clone(),
        shutdown.finished.clone(),
    );
    let auth = &app_state.oauth.auth;
    spawn_auth_state_gc(
        AuthGcTargets::new(&auth.sessions, &auth.config, &background_db),
        shutdown.stop.clone(),
    );
    // Cloned before `serve` takes the state: the detached audit work must be
    // drained after the listener stops, and the request pool closed after that.
    let detached = app_state.mcp.detached.clone();
    let fence_db = app_state.mcp.fence_db.clone();

    let served = serve(
        &config,
        settings,
        app_state,
        config_path.to_path_buf(),
        hangups,
        shutdown.stop.clone(),
    )
    .await;
    let pools = [
        ("background", background_db),
        ("fence", fence_db),
        ("request", state_db),
    ];
    shutdown.finish(&detached, pools).await;
    served
}

/// Insecure target TLS should not go unnoticed in a deploy log; `--check`
/// prints the same lines.
fn warn_unverified_target_tls(config_file: &ConfigFile) {
    for warning in cli::tls_warnings(config_file) {
        tracing::warn!("{warning}");
    }
}
