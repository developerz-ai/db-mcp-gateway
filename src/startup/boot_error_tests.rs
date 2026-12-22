//! Each way boot fails has a code to alert on, a cause and a next step, and
//! never a secret.

use std::path::PathBuf;

use db_mcp_gateway::audit::stream::SyslogTls;
use db_mcp_gateway::config::ConfigFile;

use super::*;

fn diagnosed(err: impl Into<anyhow::Error>) -> Diagnosis {
    diagnose(&err.into())
}

fn unreadable(kind: ErrorKind) -> SecretError {
    SecretError::FileUnreadable {
        path: PathBuf::from("/etc/gateway/secrets/app/password"),
        source: kind.into(),
    }
}

/// The two production crash loops: a config newer than the image, and a
/// secret file that was not mounted yet.
#[test]
fn a_config_the_image_does_not_know_says_to_roll_the_image_first() {
    let err = ConfigFile::from_yaml_str("servers:\n  - { name: a, kind: tomorrow }\n").unwrap_err();
    let Diagnosis { code, remedy } = diagnosed(err);
    assert_eq!(code, "config_invalid");
    assert!(remedy.contains(VERSION), "{remedy}");
    assert!(remedy.contains("--check --no-secrets"), "{remedy}");
}

#[test]
fn a_missing_secret_file_and_an_unreadable_one_get_different_advice() {
    let missing = unresolved_secrets(&[&unreadable(ErrorKind::NotFound)]);
    let denied = unresolved_secrets(&[&unreadable(ErrorKind::PermissionDenied)]);
    assert_eq!(missing.code, "secret_unresolved");
    assert_eq!(denied.code, "secret_unresolved");
    assert!(missing.remedy.contains("mount"), "{}", missing.remedy);
    assert!(denied.remedy.contains("fsGroup"), "{}", denied.remedy);

    let both = unresolved_secrets(&[
        &unreadable(ErrorKind::NotFound),
        &SecretError::EnvNotSet("A".to_owned()),
        &unreadable(ErrorKind::NotFound),
    ]);
    assert_eq!(both.remedy.matches("does not exist").count(), 1);
    assert!(both.remedy.contains("environment variable"));
}

/// A CA file that was not mounted, or is empty, is no bug to report.
#[test]
fn a_syslog_sink_without_its_ca_says_where_to_mount_it() {
    let ca = tempfile::NamedTempFile::new().unwrap();
    for path in [ca.path(), &ca.path().join("missing")] {
        let err = SyslogTls::from_ca_file(path).unwrap_err();
        let err = anyhow::Error::new(err).context("logging.stream: syslog sink");
        let Diagnosis { code, remedy } = diagnose(&err);
        assert_eq!(code, "syslog_ca_invalid", "{err:#}");
        assert!(remedy.contains("`ca_file`"), "{remedy}");
        assert!(!remedy.contains("bug"), "{remedy}");
    }
}

#[test]
fn a_taken_port_names_its_variable() {
    let err = BindError {
        var: "METRICS_BIND",
        addr: "127.0.0.1:9090".parse().unwrap(),
        source: ErrorKind::AddrInUse.into(),
    };
    let Diagnosis { code, remedy } = diagnosed(err);
    assert_eq!(code, "listener_failed");
    assert!(remedy.contains("METRICS_BIND"), "{remedy}");
}

/// A refusal wrapped in context is still told apart, and one nobody typed
/// still gets a record.
#[test]
fn context_does_not_hide_the_code_and_the_rest_is_unknown() {
    let wrapped = anyhow::Error::new(PermissionsDsnMissing).context("permissions store");
    let Diagnosis { code, remedy } = diagnose(&wrapped);
    assert_eq!(code, "environment_invalid");
    // `cli/check/boot_env.rs` leaves these to boot.
    assert!(remedy.contains("not every unset one, nor a weak signing key"));
    assert_eq!(diagnose(&anyhow::anyhow!("surprise")).code, "unknown");
}
