//! What boot can judge without the state DB, beside `Config` and `AuthConfig`:
//! read before it waits for that one and migrates it. A typo here is then
//! refused at once, and leaves the schema to the release that runs.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use axum_server::tls_rustls::RustlsConfig;
use db_mcp_gateway::auth::LoginOptions;
use db_mcp_gateway::config::{Config, TlsConfig};
use db_mcp_gateway::exec::pg;
use db_mcp_gateway::transport::client_ip::TrustedProxies;
use db_mcp_gateway::transport::origin::AllowedOrigins;
use db_mcp_gateway::transport::tls;
use tokio::net::TcpSocket;

use super::boot_error::BindError;

pub(crate) struct Settings {
    pub(crate) login: LoginOptions,
    pub(super) allowed_origins: AllowedOrigins,
    pub(super) trusted_proxies: TrustedProxies,
    /// The served certificate and where it is; `None` with TLS off.
    pub(super) tls: Option<(PathBuf, RustlsConfig)>,
    /// `GATEWAY_BIND`, taken but not yet listening: a port in use is found
    /// here, and until `serve` a probe is refused instead of left waiting.
    pub(super) socket: TcpSocket,
}

impl Settings {
    pub(crate) async fn read(config: &Config) -> anyhow::Result<Self> {
        pg::init_cancel_pool_size_from_env()?;
        Ok(Self {
            socket: reserve(config.bind).map_err(|err| gateway_bind(config.bind, err))?,
            login: LoginOptions::from_env()?,
            allowed_origins: AllowedOrigins::from_env(config.bind)?,
            trusted_proxies: TrustedProxies::from_env()?,
            tls: match &config.tls {
                TlsConfig::Enabled {
                    cert_path,
                    key_path,
                } => Some((cert_path.clone(), tls::load(cert_path, key_path).await?)),
                TlsConfig::Disabled => None,
            },
        })
    }
}

fn reserve(addr: SocketAddr) -> io::Result<TcpSocket> {
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }?;
    // As every listener here: a restart does not wait for old connections.
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    Ok(socket)
}

pub(super) fn gateway_bind(addr: SocketAddr, source: io::Error) -> BindError {
    BindError {
        var: "GATEWAY_BIND",
        addr,
        source,
    }
}
