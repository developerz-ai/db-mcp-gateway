//! Bind the listener (TLS or dev-only plain HTTP) and serve until a shutdown
//! signal drains it.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use axum::Extension;
use axum_server::Server;
use axum_server::accept::NoDelayAcceptor;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use db_mcp_gateway::config::reload::ReloadTargets;
use db_mcp_gateway::config::{Config, TlsConfig};
use db_mcp_gateway::transport::client_ip::TrustedProxies;
use db_mcp_gateway::transport::origin::AllowedOrigins;
use db_mcp_gateway::transport::{self, AppState, tls};

use super::boot_error::BindError;
use super::spawn_reload_on_sighup;

/// Headroom past the request ceiling so a request that runs right up to the
/// router timeout still gets its response out before the connection is cut.
const DRAIN_MARGIN: Duration = Duration::from_secs(5);

/// How long in-flight requests get after SIGTERM: the `/mcp` request timeout
/// (the slowest legitimate request) plus margin. A shorter window cuts a slow call mid-flight and
/// loses its completion audit row. The pod's `terminationGracePeriodSeconds`
/// must exceed this plus the detached-audit drain and the pool close
/// (`shutdown`'s tests hold the chart to it).
pub(crate) const DRAIN_WINDOW: Duration =
    Duration::from_secs(transport::MCP_TIMEOUT.as_secs() + DRAIN_MARGIN.as_secs());

/// The most the head of an HTTP/1.1 request may take: what the proxies in front
/// let through (Envoy 60 KiB, an AWS load balancer 64). hyper's own limit is
/// 408 KiB, kept for anybody who sends that much of one.
const HEAD_BYTES: usize = 64 * 1024;
/// The same for HTTP/2, where each stream has a head of its own. It holds an
/// OIDC token of 16 KiB with all that proxies add; hyper's own limit is 16, for
/// 200 streams, so with half of these a connection can hold no more than that.
const HTTP2_HEAD_BYTES: u32 = 32 * 1024;
const HTTP2_STREAMS: u32 = 100;

/// How long a client may hold a connection it does nothing with. Without a
/// bound it could for ever, before any login.
#[derive(Debug, Clone, Copy)]
pub(super) struct IdleBounds {
    /// For a new connection to send its first request.
    first_request: Duration,
    /// HTTP/1.1: for one already used to send the headers of its next. Also
    /// ends idle connections, so it outlasts what proxies keep theirs for
    /// (nginx 1 min, Traefik 90 s, Cloudflare 15 min, Envoy an hour): closing
    /// first would fail the request they are just sending on one.
    next_request: Duration,
    /// HTTP/2: a client not heard from for this long is sent a ping. Its
    /// library answers that, also while the client waits for a long call.
    ping_after: Duration,
    /// HTTP/2: for the answer. The ping comes after all that is already on its
    /// way to the client, so this leaves the slowest reader an answer allows
    /// (64 KiB/s, `transport::write_out`) time to get through 7 MiB.
    pong_within: Duration,
}

pub(super) const IDLE_BOUNDS: IdleBounds = IdleBounds {
    first_request: Duration::from_secs(30),
    next_request: Duration::from_secs(61 * 60),
    ping_after: Duration::from_secs(60),
    pong_within: Duration::from_secs(120),
};

/// A server for plain HTTP. Every write goes out at once: an answer takes
/// several, and Nagle's algorithm would keep the last short one until the
/// client has acknowledged those before it, which clients put off for 40 ms.
pub(super) fn http(listener: TcpListener) -> io::Result<Server<SocketAddr, NoDelayAcceptor>> {
    Ok(axum_server::from_tcp(listener)?.acceptor(NoDelayAcceptor::new()))
}

/// [`http`], under TLS.
fn https(
    listener: TcpListener,
    rustls: RustlsConfig,
) -> io::Result<Server<SocketAddr, RustlsAcceptor<NoDelayAcceptor>>> {
    let server = axum_server::from_tcp_rustls(listener, rustls)?;
    Ok(server.map(|tls| tls.acceptor(NoDelayAcceptor::new())))
}

/// `server`, with a limit on what a request head may take, and closing the
/// connections of clients that send nothing or are no longer there. axum-server
/// installs the timer both protocols need.
pub(super) fn bounded<A: axum_server::Address, Acc>(
    server: Server<A, Acc>,
    bounds: IdleBounds,
) -> Server<A, Acc> {
    let mut server = server.first_request_timeout(bounds.first_request);
    let http = server.http_builder();
    http.http1()
        .max_buf_size(HEAD_BYTES)
        .header_read_timeout(bounds.next_request);
    http.http2()
        .max_header_list_size(HTTP2_HEAD_BYTES)
        .max_concurrent_streams(HTTP2_STREAMS)
        .keep_alive_interval(bounds.ping_after)
        .keep_alive_timeout(bounds.pong_within);
    server
}

/// Logs what `listener` could not accept, which the server itself keeps to
/// itself. An error without an address is the listener's own, as when the
/// process has no file descriptor left: it comes back twenty times a second.
/// One with an address is about that client alone, mostly a TLS handshake.
pub(super) fn log_accept_errors(
    listener: &'static str,
) -> impl Fn(Option<&SocketAddr>, &io::Error) + Send + Sync + 'static {
    let throttle = Throttle::new(Duration::from_secs(60));
    move |client, error| {
        if let Some(client) = client {
            tracing::debug!(listener, %client, %error, "connection not taken");
        } else if let Some(failed) = throttle.count(Instant::now()) {
            tracing::warn!(
                listener,
                failed,
                %error,
                "cannot accept connections; this is logged once a minute at most. With too many \
                 open files, raise the process's limit or limit connections in the proxy in front"
            );
        }
    }
}

/// Lets one event through in each `every`, with how many there were.
#[derive(Debug)]
struct Throttle {
    every: Duration,
    start: Instant,
    /// Milliseconds after `start` until which nothing is let through.
    quiet_until: AtomicU64,
    held_back: AtomicU64,
}

impl Throttle {
    fn new(every: Duration) -> Self {
        Self {
            every,
            start: Instant::now(),
            quiet_until: AtomicU64::new(0),
            held_back: AtomicU64::new(0),
        }
    }

    /// Called by one accept loop, so never at the same time by two.
    fn count(&self, now: Instant) -> Option<u64> {
        let events = self.held_back.fetch_add(1, Relaxed) + 1;
        let since_start = now.saturating_duration_since(self.start);
        let millis = |time: Duration| u64::try_from(time.as_millis()).unwrap_or(u64::MAX);
        if millis(since_start) < self.quiet_until.load(Relaxed) {
            return None;
        }
        let quiet_until = millis(since_start.saturating_add(self.every));
        self.quiet_until.store(quiet_until, Relaxed);
        self.held_back.store(0, Relaxed);
        Some(events)
    }
}

pub(crate) async fn serve(
    config: &Config,
    app_state: AppState,
    config_path: PathBuf,
    stop: CancellationToken,
) -> anyhow::Result<()> {
    let reload = ReloadTargets {
        path: config_path,
        config: app_state.mcp.config.clone(),
        audit_sinks: app_state.mcp.audit_sinks.clone(),
        service_tokens: app_state.oauth.auth.service_tokens.clone(),
        permissions_cache: app_state.mcp.permissions_cache.clone(),
        adapter_registry: app_state.mcp.adapter_registry.clone(),
    };
    super::metrics::loaded::record_config_loaded(&reload.path).await;
    let allowed_origins = AllowedOrigins::from_env(config.bind)?;
    let trusted_proxies = TrustedProxies::from_env()?;
    let app = transport::router(config, app_state)?
        .layer(Extension(allowed_origins))
        .layer(Extension(trusted_proxies));

    let handle = axum_server::Handle::new();
    let handle_for_signal = handle.clone();
    let signalled = stop.clone();
    tokio::spawn(async move {
        signalled.cancelled().await;
        handle_for_signal.graceful_shutdown(Some(DRAIN_WINDOW));
    });
    // Bound here, not by the server: the lines below say "listening", and a
    // taken port must fail before they are logged.
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .and_then(tokio::net::TcpListener::into_std)
        .map_err(|source| BindError {
            var: "GATEWAY_BIND",
            addr: config.bind,
            source,
        })?;

    match config.tls.clone() {
        TlsConfig::Enabled {
            cert_path,
            key_path,
        } => {
            let rustls = tls::load(&cert_path, &key_path).await?;
            super::metrics::loaded::record_cert_loaded(&cert_path).await;
            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                addr = %config.bind,
                path = %config.mcp_path,
                cert_path = %cert_path.display(),
                "db-mcp-gateway listening (TLS)"
            );
            spawn_reload_on_sighup(config.tls.clone(), Some(rustls.clone()), reload, stop)?;
            let server = https(listener, rustls)?.handle(handle);
            bounded(server, IDLE_BOUNDS)
                .accept_error_handler(log_accept_errors("GATEWAY_BIND"))
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
        TlsConfig::Disabled => {
            tracing::warn!(
                addr = %config.bind,
                "TLS disabled — serving plain HTTP. This is dev-only; never deploy without TLS."
            );
            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                addr = %config.bind,
                path = %config.mcp_path,
                "db-mcp-gateway listening (plain HTTP)"
            );
            spawn_reload_on_sighup(TlsConfig::Disabled, None, reload, stop)?;
            let server = http(listener)?.handle(handle);
            bounded(server, IDLE_BOUNDS)
                .accept_error_handler(log_accept_errors("GATEWAY_BIND"))
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
#[path = "serve_tests.rs"]
mod tests;
