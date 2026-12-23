//! Why the gateway did not start, as one record on the JSON log stream. A
//! returned `anyhow` error prints as raw multi-line text on stderr, which a log
//! pipeline neither parses nor alerts on.

use std::error::Error;
use std::io::{ErrorKind, IsTerminal as _};
use std::path::Path;

use db_mcp_gateway::audit::stream::SyslogTlsError;
use db_mcp_gateway::auth::config::AuthConfigError;
use db_mcp_gateway::auth::{LoginOptionsError, ServiceTokenError};
use db_mcp_gateway::config::{
    BoolFlagError, ConfigError, ConfigFileError, ConfigLoadError, PermissionsDsnMissing,
    SecretError, shown_path,
};
use db_mcp_gateway::exec::pg::InvalidCancelPoolSize;
use db_mcp_gateway::scrub;
use db_mcp_gateway::transport::client_ip::TrustedProxiesError;
use db_mcp_gateway::transport::origin::AllowedOriginsError;
use db_mcp_gateway::transport::tls::TlsError;

use super::state_db::ConnectBudgetError;

mod own_db;

pub(crate) use own_db::{OwnDb, boot_db_error};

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
        config_path = shown_path(config_path),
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
                .or_else(|| own_db::diagnose(source))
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
    if let Some(err) = source.downcast_ref::<SyslogTlsError>() {
        return syslog_ca(err);
    }
    if let Some(ConfigLoadError::PermissionsDsnInvalid) = source.downcast_ref() {
        return Some(Diagnosis {
            code: "database_url_invalid",
            remedy: "Set PERMISSIONS_DB_DSN to a `mysql://` URL, with the reserved characters in \
                     its user name and password percent-encoded."
                .to_owned(),
        });
    }
    // The other variants wrap an error that is told apart further down the
    // chain.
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

/// Of the file alone; a TLS client that cannot be set up is the gateway's bug.
fn syslog_ca(err: &SyslogTlsError) -> Option<Diagnosis> {
    let of_the_file = !matches!(err, SyslogTlsError::Config(_));
    of_the_file.then(|| Diagnosis {
        code: "syslog_ca_invalid",
        remedy: "Mount the CA that signed the syslog receiver's certificate, as PEM and readable \
                 by the gateway's user, at the `ca_file` of that `logging.stream` sink."
            .to_owned(),
    })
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
        remedy: "Set the named environment variable to a valid value. `--check` reports every \
                 variable set to an invalid one, but not every unset one, nor a weak signing key."
            .to_owned(),
    })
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
