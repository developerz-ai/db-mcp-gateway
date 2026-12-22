//! Each way boot fails has a code to alert on, a cause and a next step, and
//! never a secret.

use std::path::PathBuf;

use db_mcp_gateway::config::ConfigFile;
use db_mcp_gateway::state::StateDbError;

use super::super::boot::boot_db_error;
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

#[test]
fn a_database_failure_is_classed_by_what_answered() {
    for (err, code) in [
        (sqlx::Error::PoolTimedOut, "database_unreachable"),
        (
            sqlx::Error::Io(ErrorKind::HostUnreachable.into()),
            "database_unreachable",
        ),
        (
            sqlx::Error::Io(ErrorKind::ReadOnlyFilesystem.into()),
            "database_read_only",
        ),
        (
            sqlx::Error::Configuration("bad url".into()),
            "database_url_invalid",
        ),
    ] {
        assert_eq!(
            diagnosed(boot_db_error("state DB", StateDbError::Connect(err))).code,
            code
        );
    }
    let migrate = StateDbError::Migrate(MigrateError::VersionMismatch(7));
    assert_eq!(
        diagnosed(boot_db_error("state DB", migrate)).code,
        "migration_failed"
    );
}

/// What a server answers with this SQLSTATE.
#[derive(Debug)]
struct Refused(&'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused")
    }
}

impl Error for Refused {}

impl sqlx::error::DatabaseError for Refused {
    fn message(&self) -> &str {
        "refused"
    }
    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        Some(self.0.into())
    }
    fn as_error(&self) -> &(dyn Error + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn Error + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn Error + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

/// A vacuum that holds the table is no reason to look at who owns the schema.
#[test]
fn a_migration_that_never_got_its_lock_says_who_to_look_for() {
    let refused = |sqlstate| sqlx::Error::Database(Box::new(Refused(sqlstate)));
    let said = |err| diagnosed(boot_db_error("state DB", StateDbError::Migrate(err)));
    let blocked = said(MigrateError::ExecuteMigration(refused("55P03"), 30));
    assert_eq!(blocked.code, "migration_blocked");
    assert!(
        blocked.remedy.contains("pg_stat_activity"),
        "{}",
        blocked.remedy
    );
    assert!(!blocked.remedy.contains("own"), "{}", blocked.remedy);
    // The migrator's own lock: whoever holds it must not be ended.
    let migrating = said(MigrateError::Execute(refused("55P03")));
    assert_eq!(migrating.code, "migration_blocked");
    assert!(
        migrating.remedy.contains("Another replica"),
        "{}",
        migrating.remedy
    );
    let denied = said(MigrateError::ExecuteMigration(refused("42501"), 30));
    assert_eq!(denied.code, "migration_failed");
}

/// `Configuration` renders the URL it could not parse.
#[test]
fn a_database_failure_never_shows_the_dsn() {
    let dsn = format!("postgres://app:{}@db.internal/app", "hunter".repeat(2));
    let source = sqlx::Error::Configuration(dsn.into());
    let err = boot_db_error("state DB", StateDbError::Connect(source));
    let shown = format!("{err:#} {}", diagnose(&err).remedy);
    assert!(!shown.contains("hunter"), "{shown}");
    assert!(!shown.contains("db.internal"), "{shown}");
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
    assert_eq!(diagnose(&wrapped).code, "environment_invalid");
    assert_eq!(diagnose(&anyhow::anyhow!("surprise")).code, "unknown");
}
