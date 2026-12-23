//! Env-driven runtime knobs: bind address, MCP path, state DB, TLS, cache TTLs.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::num::NonZeroU32;
use std::path::PathBuf;

pub use error::ConfigError;
pub use flag::{BoolFlagError, bool_flag_from_env};
use mcp_path::validate_mcp_path;
use parse::{
    parse_answer_memory, parse_audit_retention, parse_bind, parse_cache_ttl, parse_cap,
    parse_metrics_bind, parse_pool_size, tls_from_env,
};
use session_ttl::parse_session_cache_ttl;

use crate::exec::answer_memory::DEFAULT_ANSWER_MEMORY_BYTES;

mod error;
mod flag;
mod mcp_path;
mod parse;
mod session_ttl;

const DEFAULT_STATE_DB_URL: &str = "postgres://gateway:gateway-dev-only@localhost:5433/gateway";
// Evaluated at compile time: a zero literal fails the build, never the process.
const DEFAULT_STATE_DB_POOL_SIZE: NonZeroU32 = NonZeroU32::new(10).expect("non-zero literal");
/// Loopback by default: `/metrics` is not part of the public surface. A
/// cluster scrape sets `METRICS_BIND=0.0.0.0:9090` and fences the port with a
/// NetworkPolicy.
const DEFAULT_METRICS_BIND: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9090));
/// Spec 07 §Storage: "Hot — Gateway's state Postgres — 90 days (configurable)".
const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 90;
/// Spec 12 §Cache: per-user DB-grant cache TTL. 60s keeps the request path off
/// the state DB while bounding the window in which a revoked-but-not-yet-
/// invalidated grant could still be honored. Admin API writes (#52–#54) call
/// `PermissionsCache::invalidate` directly so the practical staleness is the
/// in-flight request, not the TTL.
const DEFAULT_PERMISSIONS_CACHE_TTL_SECONDS: u64 = 60;
/// A3: freshness TTL for the in-memory session cache. A cache hit older than
/// this re-reads the state DB, so a session revoked on another replica stops
/// being honored within this window. Short — revocation is security-critical.
/// `0` re-validates every request. Kept in sync with the test-facing default
/// in `auth::session_cache`; this value is the operator override.
const DEFAULT_SESSION_CACHE_TTL_SECONDS: u64 = 30;
/// Default `MAX_CONCURRENT_REQUESTS`: process-wide in-flight ceiling.
pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 512;
/// Default `MAX_CONCURRENT_PER_IDENTITY`: one caller's in-flight ceiling.
pub const DEFAULT_MAX_CONCURRENT_PER_IDENTITY: usize = 16;

#[derive(Debug, Clone)]
pub struct Config {
    /// Address the HTTP server binds to.
    pub bind: SocketAddr,
    /// Address the Prometheus `/metrics` listener binds to — a separate
    /// listener so the scrape endpoint never rides the public one.
    pub metrics_bind: SocketAddr,
    /// Path the MCP endpoint is mounted at (e.g. `/mcp`).
    pub mcp_path: String,
    /// The gateway's own Postgres (sessions, audit, denylist).
    pub state_db: StateDbConfig,
    /// Days to keep audit rows in hot storage before the pruner deletes
    /// them. Archive sink (when added) would take rows out before delete;
    /// without archive, this is the hard retention period.
    pub audit_retention_days: u32,
    /// TLS termination at the gateway. `Enabled` carries the on-disk paths
    /// the boot path reads and the SIGHUP handler reloads. `Disabled` is the
    /// dev-only escape — when set, the gateway serves plain HTTP.
    pub tls: TlsConfig,
    /// Per-user TTL for the DB-grant resolver cache (#49).
    pub permissions_cache_ttl_seconds: u64,
    /// Freshness TTL (seconds) for the session cache (A3). Bounds cross-replica
    /// revocation staleness; `0` re-validates every request.
    pub session_cache_ttl_seconds: u64,
    /// Process-wide ceiling on concurrent in-flight gated requests
    /// (`MAX_CONCURRENT_REQUESTS`; past it, 503).
    pub max_concurrent_requests: usize,
    /// Per-identity ceiling on concurrent in-flight gated requests
    /// (`MAX_CONCURRENT_PER_IDENTITY`; past it, 429).
    pub max_concurrent_per_identity: usize,
    /// Memory all answers in flight may take together, one caller's at most
    /// half of it (`ANSWER_MEMORY_MIB`; past it, 429 or 503).
    pub answer_memory_bytes: usize,
}

/// TLS state — present-and-on or explicitly-off-for-dev. Modeled as an enum
/// (not `Option<paths> + bool`) so the boot path can't accidentally serve
/// plain HTTP because the cert paths happened to be empty. Spec 12-#12: TLS
/// is the default; plain HTTP requires an explicit opt-out.
#[derive(Debug, Clone)]
pub enum TlsConfig {
    Enabled {
        cert_path: PathBuf,
        key_path: PathBuf,
    },
    /// Dev-only. Boot emits a loud warning once.
    Disabled,
}

impl TlsConfig {
    pub fn is_enabled(&self) -> bool {
        matches!(self, TlsConfig::Enabled { .. })
    }
}

/// `Debug` is hand-rolled to redact `url`, which carries the Postgres password.
#[derive(Clone)]
pub struct StateDbConfig {
    pub url: String,
    /// Request-path pool size. Zero is unrepresentable: a zero-connection
    /// pool times out every acquire.
    pub pool_size: NonZeroU32,
}

impl std::fmt::Debug for StateDbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateDbConfig")
            .field("url", &"<redacted>")
            .field("pool_size", &self.pool_size)
            .finish()
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8443)),
            metrics_bind: DEFAULT_METRICS_BIND,
            mcp_path: "/mcp".to_string(),
            state_db: StateDbConfig {
                url: DEFAULT_STATE_DB_URL.to_string(),
                pool_size: DEFAULT_STATE_DB_POOL_SIZE,
            },
            audit_retention_days: DEFAULT_AUDIT_RETENTION_DAYS,
            // No safe default for TLS exists at this layer — `from_env` resolves
            // the real value, refusing to boot if the operator didn't supply
            // cert+key or didn't explicitly opt out. `Default` is only used by
            // tests and `for_tests`; both run plain HTTP.
            tls: TlsConfig::Disabled,
            permissions_cache_ttl_seconds: DEFAULT_PERMISSIONS_CACHE_TTL_SECONDS,
            session_cache_ttl_seconds: DEFAULT_SESSION_CACHE_TTL_SECONDS,
            max_concurrent_requests: DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_concurrent_per_identity: DEFAULT_MAX_CONCURRENT_PER_IDENTITY,
            answer_memory_bytes: DEFAULT_ANSWER_MEMORY_BYTES,
        }
    }
}

impl Config {
    /// Build config from environment, falling back to defaults.
    ///
    /// `GATEWAY_BIND`, `METRICS_BIND`, `MCP_PATH`, `STATE_DB_URL`, and
    /// `STATE_DB_POOL_SIZE` override the defaults. Malformed values are startup
    /// errors — config mistakes should fail at boot, not silently. The first
    /// refusal, in reading order, is the one returned.
    pub fn from_env() -> Result<Self, ConfigError> {
        let (config, errors) = Self::read_env();
        match errors.into_iter().next() {
            Some(first) => Err(first),
            None => Ok(config),
        }
    }

    /// Every refusal [`Self::from_env`] would meet, not only the first —
    /// what `--check` reports.
    pub fn env_errors() -> Vec<ConfigError> {
        Self::read_env().1
    }

    fn read_env() -> (Self, Vec<ConfigError>) {
        let mut config = Config::default();
        let mut errors = Vec::new();

        let bind = std::env::var("GATEWAY_BIND")
            .ok()
            .map(parse_bind)
            .transpose();
        if let Some(bind) = keep(&mut errors, bind) {
            config.bind = bind;
        }
        let metrics = std::env::var("METRICS_BIND")
            .ok()
            .map(parse_metrics_bind)
            .transpose();
        if let Some(bind) = keep(&mut errors, metrics) {
            config.metrics_bind = bind;
        }
        // Only two binds that both parsed can collide.
        if errors.is_empty() && config.metrics_bind == config.bind {
            errors.push(ConfigError::MetricsBindCollides(config.bind));
        }
        let mcp_path = std::env::var("MCP_PATH")
            .ok()
            .map(validate_mcp_path)
            .transpose();
        if let Some(path) = keep(&mut errors, mcp_path) {
            config.mcp_path = path;
        }
        if let Ok(url) = std::env::var("STATE_DB_URL") {
            config.state_db.url = url;
        }
        // Read before STATE_DB_POOL_SIZE, which is bounded by the global cap.
        let global = std::env::var("MAX_CONCURRENT_REQUESTS")
            .ok()
            .map(|value| parse_cap("MAX_CONCURRENT_REQUESTS", value))
            .transpose();
        let global_failed = global.is_err();
        if let Some(cap) = keep(&mut errors, global) {
            config.max_concurrent_requests = cap;
        }
        let per_identity = std::env::var("MAX_CONCURRENT_PER_IDENTITY")
            .ok()
            .map(|value| parse_cap("MAX_CONCURRENT_PER_IDENTITY", value))
            .transpose();
        if let Some(cap) = keep(&mut errors, per_identity) {
            config.max_concurrent_per_identity = cap;
        }
        let answer_memory = std::env::var("ANSWER_MEMORY_MIB")
            .ok()
            .map(parse_answer_memory)
            .transpose();
        if let Some(bytes) = keep(&mut errors, answer_memory) {
            config.answer_memory_bytes = bytes;
        }
        // An unreadable cap is its own error; the pool is not judged against it.
        let ceiling = if global_failed {
            usize::MAX
        } else {
            config.max_concurrent_requests
        };
        let pool = std::env::var("STATE_DB_POOL_SIZE")
            .ok()
            .map(|value| parse_pool_size(value, ceiling))
            .transpose();
        if let Some(size) = keep(&mut errors, pool) {
            config.state_db.pool_size = size;
        }
        let retention = std::env::var("AUDIT_RETENTION_DAYS")
            .ok()
            .map(parse_audit_retention)
            .transpose();
        if let Some(days) = keep(&mut errors, retention) {
            config.audit_retention_days = days;
        }
        let grant_ttl = std::env::var("PERMISSIONS_CACHE_TTL_SECONDS")
            .ok()
            .map(parse_cache_ttl)
            .transpose();
        if let Some(ttl) = keep(&mut errors, grant_ttl) {
            config.permissions_cache_ttl_seconds = ttl;
        }
        let session_ttl = std::env::var("SESSION_CACHE_TTL_SECONDS")
            .ok()
            .map(|value| parse_session_cache_ttl(&value))
            .transpose();
        if let Some(ttl) = keep(&mut errors, session_ttl) {
            config.session_cache_ttl_seconds = ttl;
        }
        if let Some(tls) = keep(&mut errors, tls_from_env().map(Some)) {
            config.tls = tls;
        }
        (config, errors)
    }
}

/// The parsed value, or `None` with the refusal recorded.
fn keep<T>(errors: &mut Vec<ConfigError>, result: Result<Option<T>, ConfigError>) -> Option<T> {
    result.unwrap_or_else(|err| {
        errors.push(err);
        None
    })
}

#[cfg(test)]
mod tests;
