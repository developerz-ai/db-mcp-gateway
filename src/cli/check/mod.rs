//! `--check`: parse and validate a config and take every step boot takes with
//! it ([`Ready`]; with `--no-secrets`, those that need no secret's value)
//! without booting, then print every error, every warning and the connection
//! budget. Exit 0 when there is no error, 1 otherwise. The environment boot
//! parses is checked too, and the certificate it names ([`boot_env`]).
//!
//! Every line is built from the schema's own field names and the config's
//! names (servers, databases, groups, env var names) — never a secret value.

mod boot_env;
mod budget;
pub(in crate::cli) mod env_names;
mod secret_refs;
mod warnings;

use std::io::Read as _;
use std::path::Path;

use db_mcp_gateway::config::{
    ConfigFile, ConfigFileError, ConfigLoadError, Ready, Secrets, shown_path,
};
use serde::Serialize;

pub use budget::{cancel_pool_size, server_budget};
pub use warnings::tls_warnings;

use super::{CheckArgs, CliError, EXIT_FAILED, EXIT_OK};
use boot_env::Certificate;
use secret_refs::SecretRef;

/// What `--check` found. Printed as text, or whole as JSON (`--json`): the
/// field names are what CI jobs parse.
#[derive(Debug, Serialize)]
struct Report {
    gateway_version: &'static str,
    git_sha: String,
    config: String,
    valid: bool,
    /// `false` with `--no-secrets`, or when the config itself is invalid.
    secrets_resolved: bool,
    errors: Vec<String>,
    warnings: Vec<String>,
    secret_refs: Vec<SecretRef>,
    #[serde(skip)]
    parsed: Option<ConfigFile>,
}

pub async fn run(args: CheckArgs) -> Result<u8, CliError> {
    let report = check(&args).await?;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|err| CliError::Invalid(format!("could not render the report: {err}")))?;
        println!("{json}");
    } else {
        print(&report, args.no_secrets);
    }
    Ok(if report.valid { EXIT_OK } else { EXIT_FAILED })
}

async fn check(args: &CheckArgs) -> Result<Report, CliError> {
    let mut report = Report {
        gateway_version: env!("CARGO_PKG_VERSION"),
        git_sha: crate::startup::git_sha(),
        config: shown_path(&args.config),
        valid: false,
        secrets_resolved: false,
        errors: Vec::new(),
        warnings: Vec::new(),
        secret_refs: Vec::new(),
        parsed: None,
    };
    match load(&args.config)? {
        Ok((config, deprecated)) => {
            report.errors = deprecated.iter().map(ToString::to_string).collect();
            let secrets = if args.no_secrets {
                Secrets::Skip
            } else {
                Secrets::Resolve
            };
            let (config, refused) = Ready::check(config, secrets);
            report.secrets_resolved =
                !args.no_secrets && !refused.iter().any(ConfigLoadError::is_unresolved_secret);
            let refused = refused.iter().flat_map(ConfigLoadError::lines);
            report.errors.extend(refused);
            let env: Vec<String> = std::env::vars_os()
                .filter_map(|(name, _)| name.into_string().ok())
                .collect();
            report.warnings = warnings::collect(&config, &env);
            report.secret_refs = secret_refs::collect(&config);
            report.parsed = Some(config);
        }
        Err(err) => report.errors = err.into_list().iter().map(ToString::to_string).collect(),
    }
    report.errors.extend(env_errors());
    match boot_env::served_certificate().await {
        Certificate::Fine => {}
        Certificate::Absent => report.warnings.push(
            "TLS_CERT_PATH and TLS_KEY_PATH name no file here: the certificate is not checked"
                .to_owned(),
        ),
        Certificate::Refused(cause) => report
            .errors
            .push(format!("TLS_CERT_PATH and TLS_KEY_PATH: {cause}")),
    }
    report.valid = report.errors.is_empty();
    Ok(report)
}

/// The config, and the mistakes boot only warns about until 3.0: errors here,
/// where failing costs no outage.
type Checked = Result<(ConfigFile, Vec<ConfigFileError>), ConfigFileError>;

/// The outer error is stdin's alone: a file that cannot be read is a finding
/// about the config, like any other.
fn load(path: &Path) -> Result<Checked, CliError> {
    if path != Path::new("-") {
        return Ok(ConfigFile::check_file(path));
    }
    let mut yaml = String::new();
    std::io::stdin()
        .read_to_string(&mut yaml)
        .map_err(|source| CliError::io("read the config from stdin", source))?;
    Ok(ConfigFile::check_text(&yaml, Path::new("<stdin>")))
}

fn print(report: &Report, no_secrets: bool) {
    println!("config: {}", report.config);
    if report.parsed.is_some() && no_secrets {
        println!("secrets: not resolved, service tokens not checked (--no-secrets)");
    }
    print_lines("error", &report.errors);
    print_lines("warning", &report.warnings);
    // An invalid PG_CANCEL_POOL_SIZE is already an env error above.
    if let Some(config) = &report.parsed
        && let Ok(cancel) = budget::cancel_pool_size()
    {
        budget::print(config, cancel);
    }
    let verdict = if report.valid { "valid" } else { "invalid" };
    println!(
        "result: {verdict} ({} error(s), {} warning(s))",
        report.errors.len(),
        report.warnings.len()
    );
}

/// One line per invalid variable: its name, never its value.
fn env_errors() -> impl Iterator<Item = String> {
    boot_env::invalid_variables()
        .into_iter()
        .map(|name| format!("environment variable {name}: boot refuses its value"))
}

fn print_lines(label: &str, lines: &[String]) {
    for line in lines {
        println!("{label}: {line}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    /// As a server, a database, or the file itself, there or not.
    #[tokio::test]
    async fn a_token_pasted_as_a_name_is_not_in_the_report() {
        let token = format!("dbmcp_svc_{}", "0123456789abcdef".repeat(4));
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join(&token);
        let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
        let yaml = format!(
            "servers:
  - name: {token}
    kind: postgres
    host: h
    databases: [{{ name: {token}, role: ro, password: '${{ENV:PW}}' }}]
  - name: {token}2
    kind: kubernetes
    host: h
    kubernetes: {{ ca_file: {ca}, token_file: /t }}
"
        );
        std::fs::write(&file, yaml).unwrap();
        for (config, refs) in [(file, 2), (PathBuf::from(&token), 0)] {
            let args = CheckArgs {
                config,
                no_secrets: true,
                json: true,
            };
            let report = check(&args).await.unwrap();
            assert_eq!(report.secret_refs.len(), refs, "{:?}", report.errors);
            let json = serde_json::to_string(&report).unwrap();
            assert!(!json.contains(&token), "{json}");
        }
    }
}
