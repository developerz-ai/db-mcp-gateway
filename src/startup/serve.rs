//! Bind the listener (TLS or dev-only plain HTTP) and serve until a shutdown
//! signal drains it.

use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::time::Duration;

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

/// How long a new connection has to send its first request, and one already
/// used to send the headers of its next. Without a bound a client that never
/// finishes them holds its connection for ever, before any login. The second
/// also ends idle keep-alive connections, so it outlasts what proxies keep
/// theirs for (nginx 1 min, Traefik 90 s, Cloudflare 15 min, Envoy an hour):
/// closing first would fail the request they are just sending on one.
const FIRST_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const NEXT_REQUEST_TIMEOUT: Duration = Duration::from_secs(61 * 60);

/// A server for plain HTTP. Every write goes out at once: an answer takes
/// several, and Nagle's algorithm would keep the last short one until the
/// client has acknowledged those before it, which clients put off for 40 ms.
fn http(listener: TcpListener) -> io::Result<Server<SocketAddr, NoDelayAcceptor>> {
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

/// `server`, closing connections whose client does not get on with it.
fn bound_header_reads<A: axum_server::Address, Acc>(
    server: Server<A, Acc>,
    first: Duration,
    next: Duration,
) -> Server<A, Acc> {
    let mut server = server.first_request_timeout(first);
    server.http_builder().http1().header_read_timeout(next);
    server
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
            bound_header_reads(server, FIRST_REQUEST_TIMEOUT, NEXT_REQUEST_TIMEOUT)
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
            bound_header_reads(server, FIRST_REQUEST_TIMEOUT, NEXT_REQUEST_TIMEOUT)
                .serve(app.into_make_service_with_connect_info::<SocketAddr>())
                .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum_server::accept::Accept;
    use db_mcp_gateway::transport::{MCP_TIMEOUT, tls::install_crypto_provider};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};

    use super::*;

    const REQUEST: &str = "GET / HTTP/1.1\r\nHost: gateway\r\n\r\n";

    /// A listener for a server, and a connection of a client to it: both ends.
    async fn connection() -> (std::net::TcpListener, TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("has an address");
        let client = TcpStream::connect(addr).await.expect("connects");
        let (accepted, _) = listener.accept().await.expect("accepts");
        assert!(!accepted.nodelay().expect("reads"), "set by the system");
        (listener.into_std().expect("std"), client, accepted)
    }

    #[tokio::test]
    async fn plain_connections_send_every_write_at_once() {
        let (listener, _client, accepted) = connection().await;
        let server = http(listener).expect("server");
        let (stream, ()) = server.get_ref().accept(accepted, ()).await.expect("taken");
        assert!(stream.nodelay().expect("reads"));
    }

    #[tokio::test]
    async fn tls_connections_send_every_write_at_once() {
        install_crypto_provider();
        let key = rcgen::KeyPair::generate().expect("a key");
        let names = vec!["localhost".to_owned()];
        let cert = rcgen::CertificateParams::new(names).expect("parameters");
        let cert = cert.self_signed(&key).expect("a certificate");
        let pem = (cert.pem().into_bytes(), key.serialize_pem().into_bytes());
        let rustls = RustlsConfig::from_pem(pem.0, pem.1).await.expect("loads");
        let mut roots = RootCertStore::empty();
        roots.add(cert.der().clone()).expect("a root");
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();

        let (listener, client, accepted) = connection().await;
        let server = https(listener, rustls).expect("server");
        let name = "localhost".try_into().expect("a name");
        let (client, taken) = tokio::join!(
            TlsConnector::from(Arc::new(config)).connect(name, client),
            server.get_ref().accept(accepted, ()),
        );
        client.expect("a handshake");
        let (stream, _) = taken.expect("taken");
        assert!(stream.get_ref().0.nodelay().expect("reads"));
    }

    /// Send `text` and read until the server closes; `None` if it does not.
    async fn reply(addr: SocketAddr, text: &str) -> Option<String> {
        let mut stream = TcpStream::connect(addr).await.expect("connects");
        stream.write_all(text.as_bytes()).await.expect("sends");
        let mut answer = String::new();
        let read = stream.read_to_string(&mut answer);
        match tokio::time::timeout(Duration::from_secs(5), read).await {
            Ok(read) => read.map(|_| answer).ok(),
            Err(_elapsed) => None,
        }
    }

    #[tokio::test]
    async fn a_client_that_never_finishes_its_headers_is_dropped() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
        let addr = listener.local_addr().expect("has an address");
        let server = http(listener.into_std().expect("std")).expect("server");
        let app = axum::Router::new().route("/", axum::routing::get(|| async { "hi" }));
        let limit = Duration::from_millis(200);
        let served = bound_header_reads(server, limit, limit).serve(app.into_make_service());
        let served = tokio::spawn(served);

        for (sent, answers) in [
            (String::new(), 0),
            ("GET / HTTP/1.1\r\nHost: ga".to_owned(), 0),
            (REQUEST.to_owned(), 1),
            (format!("{REQUEST}GET / HTTP/1.1\r\nHost: ga"), 1),
        ] {
            let answer = reply(addr, &sent).await;
            let answer = answer.unwrap_or_else(|| panic!("still open after {sent:?}"));
            assert_eq!(
                answer.matches("200 OK").count(),
                answers,
                "{sent:?}: {answer}"
            );
        }
        served.abort();
    }

    /// The drain must outlast the slowest `/mcp` request or SIGTERM loses its
    /// outcome audit row.
    #[test]
    fn drain_window_outlasts_the_mcp_request_timeout() {
        assert!(
            DRAIN_WINDOW > MCP_TIMEOUT,
            "{DRAIN_WINDOW:?} <= {MCP_TIMEOUT:?}"
        );
    }
}
