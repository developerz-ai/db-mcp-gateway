//! Why the gateway did not start, as one record on the JSON log stream. A
//! returned `anyhow` error prints as raw multi-line text on stderr, which a log
//! pipeline neither parses nor alerts on.

use std::error::Error;
use std::io::{ErrorKind, IsTerminal as _};
use std::path::Path;

use sqlx::migrate::MigrateError;

use db_mcp_gateway::auth::config::AuthConfigError;
use db_mcp_gateway::auth::{LoginOptionsError, ServiceTokenError};
use db_mcp_gateway::config::{
    BoolFlagError, ConfigError, ConfigFileError, ConfigLoadError, SecretError,
};
use db_mcp_gateway::exec::pg::InvalidCancelPoolSize;
use db_mcp_gateway::scrub;
use db_mcp_gateway::transport::client_ip::TrustedProxiesError;
use db_mcp_gateway::transport::origin::AllowedOriginsError;
use db_mcp_gateway::transport::tls::TlsError;

use super::boot::{BootDbError, PermissionsDsnMissing};
use super::state_db::ConnectBudgetError;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// A listener that could not be opened, naming the variable that placed it.
#[derive(Debug, thiserror::Error)]
#[error("cannot listen on {var} {addr}")]
pub(crate) struct BindError {
    pub(crate) var: &'static str,
    pub(crate) addr: std::net::SocketAddr,
    #[source]
    pub(crate) source: std::io::Error,
}

/// `code` is stable: alert rules match on it.
#[derive(Debug, PartialEq, Eq)]
struct Diagnosis {
    code: &'static str,
    remedy: String,
}

/// Log `err` with its cause and what to do about it. The `boot` target stays
/// on under every `RUST_LOG` (`logging::ALWAYS_ON`).
pub(crate) fn report(err: &anyhow::Error, config_path: &Path) {
    let Diagnosis { code, remedy } = diagnose(err);
    let cause = masked(&format!("{err:#}"));
    tracing::error!(
        target: "boot",
        code,
        cause,
        remedy,
        config_path = %config_path.display(),
        version = VERSION,
        "gateway failed to start"
    );
    if std::io::stderr().is_terminal() {
        eprintln!("error: {cause}\nremedy: {remedy}");
    }
}

/// The typed errors carry no credential; this covers a dependency's text.
fn masked(text: &str) -> String {
    match scrub::shared() {
        Ok(scrubber) => scrubber.scrub_str(text),
        // Then this is the boot error, and it names only the pattern.
        Err(err) => err.to_string(),
    }
}

fn diagnose(err: &anyhow::Error) -> Diagnosis {
    err.chain()
        .find_map(|source| {
            of_config(source)
                .or_else(|| of_environment(source))
                .or_else(|| of_state_db(source))
                .or_else(|| of_listener(source))
        })
        .unwrap_or_else(|| Diagnosis {
            code: "unknown",
            remedy: "Read the cause; with none that you can act on, report it as a gateway bug."
                .to_owned(),
        })
}

fn of_config(source: &(dyn Error + 'static)) -> Option<Diagnosis> {
    if let Some(err) = source.downcast_ref::<ConfigFileError>() {
        return Some(config_file(err));
    }
    if let Some(err) = source.downcast_ref::<ServiceTokenError>() {
        return Some(match err {
            ServiceTokenError::Resolve(_, err) => unresolved_secrets(&[err]),
            _ => Diagnosis {
                code: "service_token_invalid",
                remedy: "Mint a token per account with `db-mcp-gateway mint-service-token <name>` \
                         and store that exact value in the referenced secret."
                    .to_owned(),
            },
        });
    }
    // Boot reads the file and resolves its secrets in two steps, so of the
    // load error's variants only this one reaches it.
    if let ConfigLoadError::Secrets(errors) = source.downcast_ref()? {
        let errors: Vec<&SecretError> = errors.iter().map(|site| &site.error).collect();
        return Some(unresolved_secrets(&errors));
    }
    None
}

fn config_file(err: &ConfigFileError) -> Diagnosis {
    if let ConfigFileError::Read { .. } = err {
        return Diagnosis {
            code: "config_unreadable",
            remedy: "Mount the config file at this path, readable by the gateway's user, or point \
                     --config / DB_MCP_GATEWAY_CONFIG at it."
                .to_owned(),
        };
    }
    Diagnosis {
        code: "config_invalid",
        remedy: format!(
            "Fix the config. If it uses a key or value added after {VERSION}, this image is older \
             than its config: roll out the newer image first, then the config. To catch both \
             before a rollout, run the image you deploy with `--config <file> --check --no-secrets`."
        ),
    }
}

/// The reason a file is unreadable decides the fix, and the config error does
/// not print it.
fn unresolved_secrets(errors: &[&SecretError]) -> Diagnosis {
    let mut remedies: Vec<&str> = errors.iter().map(|err| secret_remedy(err)).collect();
    remedies.sort_unstable();
    remedies.dedup();
    Diagnosis {
        code: "secret_unresolved",
        remedy: remedies.join(" "),
    }
}

fn secret_remedy(err: &SecretError) -> &'static str {
    match err {
        SecretError::FileUnreadable { source, .. } if source.kind() == ErrorKind::NotFound => {
            "A secret file does not exist: create the Secret and mount it before the config that \
             names it is rolled out, and check the mount path and the key."
        }
        SecretError::FileUnreadable { source, .. }
            if source.kind() == ErrorKind::PermissionDenied =>
        {
            "A secret file exists but the gateway's user may not read it: fix its mode or group \
             (Kubernetes: `fsGroup`)."
        }
        SecretError::FileUnreadable { .. } => {
            "A secret file cannot be read as UTF-8 text: check the mount path and the content."
        }
        SecretError::FileEmpty(_) => "A secret file is empty: write the value into the Secret.",
        SecretError::EnvNotSet(_) | SecretError::EnvNotUtf8(_) => {
            "Set the environment variable the reference names to a non-empty UTF-8 value."
        }
        _ => "Use a `${ENV:NAME}` or `${FILE:/path}` reference.",
    }
}

fn of_environment(source: &(dyn Error + 'static)) -> Option<Diagnosis> {
    let tls = source.is::<TlsError>()
        || matches!(
            source.downcast_ref::<ConfigError>(),
            Some(ConfigError::TlsCertUnreadable { .. } | ConfigError::TlsKeyUnreadable { .. })
        );
    if tls {
        return Some(Diagnosis {
            code: "tls_unreadable",
            remedy: "Mount a PEM certificate chain and its private key, readable by the gateway's \
                     user, at TLS_CERT_PATH and TLS_KEY_PATH."
                .to_owned(),
        });
    }
    let environment = source.is::<ConfigError>()
        || source.is::<AuthConfigError>()
        || source.is::<LoginOptionsError>()
        || source.is::<BoolFlagError>()
        || source.is::<ConnectBudgetError>()
        || source.is::<PermissionsDsnMissing>()
        || source.is::<InvalidCancelPoolSize>()
        || source.is::<TrustedProxiesError>()
        || source.is::<AllowedOriginsError>();
    environment.then(|| Diagnosis {
        code: "environment_invalid",
        remedy: "Set the named environment variable to a valid value; `--check` reports every \
                 invalid one at once."
            .to_owned(),
    })
}

fn of_state_db(source: &(dyn Error + 'static)) -> Option<Diagnosis> {
    if let Some(err) = source.downcast_ref::<MigrateError>() {
        if let Some(remedy) = waited_for_a_lock(err) {
            return Some(Diagnosis {
                code: "migration_blocked",
                remedy: remedy.to_owned(),
            });
        }
        return Some(Diagnosis {
            code: "migration_failed",
            remedy: "If STATE_DB_URL's role does not own the schema, run the migrations as the \
                     owner before the rollout. A migration that was modified means the schema came \
                     from another build: run a released image."
                .to_owned(),
        });
    }
    let err = source.downcast_ref::<BootDbError>()?;
    // `database/28P01`, `io/TimedOut`: the kind, then its detail.
    let (code, remedy) = match err.class.split('/').next().unwrap_or_default() {
        _ if err.class == "io/ReadOnlyFilesystem" => (
            "database_read_only",
            "The database answered and takes no writes: the connection URL leads to a standby, or \
             writes are turned off. After a failover, check where its host name points.",
        ),
        "configuration" => (
            "database_url_invalid",
            "The connection URL does not parse: percent-encode reserved characters in its password.",
        ),
        "database" => (
            "database_refused",
            "The database answered and refused the login: check the user, password and database \
             name (SQLSTATE 28P01 password, 3D000 no such database, 53300 no free connection).",
        ),
        "tls" => (
            "database_tls_failed",
            "The TLS handshake failed: check `sslmode` and `sslrootcert` in the connection URL \
             against the certificate the database presents.",
        ),
        _ => (
            "database_unreachable",
            "Nothing answered: check the host, port, DNS, network policy and that the database is \
             up. STATE_DB_CONNECT_TIMEOUT_SECONDS sets how long boot waits for the state DB.",
        ),
    };
    Some(Diagnosis {
        code,
        remedy: remedy.to_owned(),
    })
}

/// What to do when the migration's `lock_timeout` ran out (SQLSTATE 55P03).
/// Before the first migration, the lock is the migrator's own.
fn waited_for_a_lock(err: &MigrateError) -> Option<&'static str> {
    let (source, remedy) = match err {
        MigrateError::Execute(source) => (
            source,
            "Another replica was still migrating after the minute boot waited. Let it finish, then \
             start again: ending its session undoes the migration it is in.",
        ),
        MigrateError::ExecuteMigration(source, _) => (
            source,
            "Another session kept a lock on a table the migration changes for the whole minute boot \
             waited. That migration changed nothing. Find it in `pg_locks` joined with `pg_stat_activity`: a \
             VACUUM, a CREATE INDEX CONCURRENTLY, an autovacuum to prevent wraparound, or a \
             transaction left open. Let it finish or end it, then start again.",
        ),
        _ => return None,
    };
    let code = source.as_database_error()?.code()?;
    (code == "55P03").then_some(remedy)
}

fn of_listener(source: &(dyn Error + 'static)) -> Option<Diagnosis> {
    let err = source.downcast_ref::<BindError>()?;
    Some(Diagnosis {
        code: "listener_failed",
        remedy: format!(
            "Free that address, or move the listener with {} (a port below 1024 needs a privilege \
             the image does not have).",
            err.var
        ),
    })
}

#[cfg(test)]
#[path = "boot_error_tests.rs"]
mod tests;
