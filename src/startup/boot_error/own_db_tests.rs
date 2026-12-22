//! Each remedy fits every way its database can have failed, names the variable
//! of that database, and shows none of what the driver said.

use std::io::ErrorKind;

use sqlx::{Connection, PgConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;

fn connect(db: OwnDb, err: sqlx::Error) -> Diagnosis {
    diagnosed(&boot_db_error(db, StateDbError::Connect(err)))
}

fn migrate(db: OwnDb, err: MigrateError) -> Diagnosis {
    diagnosed(&boot_db_error(db, StateDbError::Migrate(err)))
}

fn diagnosed(err: &anyhow::Error) -> Diagnosis {
    err.chain().find_map(diagnose).expect("a diagnosis")
}

/// What a server answers with this SQLSTATE.
#[derive(Debug)]
struct Refused(&'static str);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

fn refused(sqlstate: &'static str) -> sqlx::Error {
    sqlx::Error::Database(Box::new(Refused(sqlstate)))
}

#[test]
fn a_failed_connection_is_classed_by_what_answered() {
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
        (sqlx::Error::Tls("no".into()), "database_tls_failed"),
        (refused("28P01"), "database_refused"),
        // MySQL has no connection left; its driver does not try again.
        (refused("08004"), "database_unreachable"),
    ] {
        let class = connect_error_class(&err);
        assert_eq!(connect(OwnDb::State, err).code, code, "{class}");
    }
}

/// The driver tries again while a server is full or starting, so all boot
/// hears of either is that the time was up, as for a host that is not there.
#[test]
fn a_timeout_is_not_taken_for_a_server_that_does_not_answer() {
    let late = connect(OwnDb::State, sqlx::Error::PoolTimedOut).remedy;
    for cause in ["nothing answers", "is starting", "`max_connections`"] {
        assert!(late.contains(cause), "no `{cause}`: {late}");
    }
    let refusal = connect(OwnDb::State, refused("28P01")).remedy;
    assert!(!refusal.contains("53300"), "{refusal}");
    // Postgres' code for a role that may log in, but not use this database.
    assert!(refusal.contains("42501"), "{refusal}");
}

/// Whoever is told to change the role after a dropped connection looks in the
/// wrong place.
#[test]
fn a_connection_lost_while_migrating_is_no_matter_of_the_schemas_owner() {
    let dropped = || sqlx::Error::Io(ErrorKind::ConnectionReset.into());
    for (err, code) in [
        (MigrateError::Execute(dropped()), "database_unreachable"),
        (
            MigrateError::ExecuteMigration(dropped(), 30),
            "database_unreachable",
        ),
        (
            MigrateError::Execute(sqlx::Error::PoolTimedOut),
            "database_unreachable",
        ),
        (
            MigrateError::ExecuteMigration(refused("57P01"), 30),
            "database_unreachable",
        ),
        (MigrateError::Execute(refused("28P01")), "database_refused"),
    ] {
        let shown = err.to_string();
        let Diagnosis { code: got, remedy } = migrate(OwnDb::State, err);
        assert_eq!(got, code, "{shown}");
        assert!(!remedy.contains("owner"), "{shown}: {remedy}");
        // That is the wait for the first connection; this one is a minute.
        let wait = "STATE_DB_CONNECT_TIMEOUT_SECONDS";
        assert!(!remedy.contains(wait), "{shown}: {remedy}");
    }
}

/// A role that may not use the database is refused with the SQLSTATE of a role
/// that does not own a table, and with the names of both.
#[tokio::test]
async fn a_login_refused_while_migrating_shows_only_its_class() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refuse = async {
        let (mut client, _) = listener.accept().await.unwrap();
        let _ = client.read(&mut [0; 1024]).await;
        let fields = b"SFATAL\0VFATAL\0C42501\0Mdenied for database \"hunter\"\0\0";
        let length = u32::try_from(fields.len() + 4).unwrap().to_be_bytes();
        let answer = [b"E", &length[..], fields].concat();
        client.write_all(&answer).await.unwrap();
        client
    };
    let url = format!("postgres://app@127.0.0.1:{port}/app?sslmode=disable");
    let (refused, _client) = tokio::join!(PgConnection::connect(&url), refuse);
    let source = MigrateError::Execute(refused.expect_err("refused"));
    let err = boot_db_error(OwnDb::State, StateDbError::Migrate(source));
    assert_eq!(diagnosed(&err).code, "database_refused");
    assert!(!format!("{err:#}").contains("hunter"), "{err:#}");
}

#[test]
fn a_migration_the_database_did_not_take_says_what_to_look_at() {
    let denied = || MigrateError::ExecuteMigration(refused("42501"), 30);
    let Diagnosis { code, remedy } = migrate(OwnDb::State, denied());
    assert_eq!(code, "migration_failed");
    assert!(remedy.contains("the role in STATE_DB_URL"), "{remedy}");
    let remedy = migrate(OwnDb::MysqlPermissions, denied()).remedy;
    assert!(
        remedy.contains("the role in PERMISSIONS_DB_DSN"),
        "{remedy}"
    );

    let other_build = migrate(OwnDb::State, MigrateError::VersionMismatch(7));
    assert_eq!(other_build.code, "migration_failed");
    assert!(
        other_build.remedy.contains("another build"),
        "{other_build:?}"
    );
    let half_done = migrate(OwnDb::MysqlPermissions, MigrateError::Dirty(3));
    assert_eq!(half_done.code, "migration_failed");
    assert!(half_done.remedy.contains("half-way"), "{half_done:?}");
}

/// A vacuum that holds the table is no reason to look at who owns the schema.
#[test]
fn a_migration_that_never_got_its_lock_says_who_to_look_for() {
    let blocked = MigrateError::ExecuteMigration(refused("55P03"), 30);
    let Diagnosis { code, remedy } = migrate(OwnDb::State, blocked);
    assert_eq!(code, "migration_blocked");
    assert!(remedy.contains("pg_stat_activity"), "{remedy}");
    assert!(!remedy.contains("own"), "{remedy}");
    // The migrator's own lock: whoever holds it must not be ended.
    let migrating = MigrateError::Execute(refused("55P03"));
    let Diagnosis { code, remedy } = migrate(OwnDb::State, migrating);
    assert_eq!(code, "migration_blocked");
    assert!(remedy.contains("Another replica"), "{remedy}");
    // MySQL's migrations are not undone with their session.
    let migrating = MigrateError::Source(Box::new(StillMigrating));
    let Diagnosis { code, remedy } = migrate(OwnDb::MysqlPermissions, migrating);
    assert_eq!(code, "migration_blocked");
    assert!(remedy.contains("Do not end its session"), "{remedy}");
}

#[test]
fn a_remedy_names_the_variable_of_the_store_that_failed() {
    for err in [
        || sqlx::Error::PoolTimedOut,
        || sqlx::Error::Io(ErrorKind::ReadOnlyFilesystem.into()),
        || sqlx::Error::Configuration("bad url".into()),
        || sqlx::Error::Tls("no".into()),
        || refused("28000"),
    ] {
        for db in [OwnDb::State, OwnDb::StateBackground, OwnDb::StateListener] {
            let remedy = connect(db, err()).remedy;
            assert!(remedy.contains("STATE_DB_URL"), "{db}: {remedy}");
        }
        let remedy = connect(OwnDb::MysqlPermissions, err()).remedy;
        assert!(remedy.contains("PERMISSIONS_DB_DSN"), "{remedy}");
        assert!(!remedy.contains("STATE_DB"), "{remedy}");
    }
}

/// `Configuration` renders the URL it could not parse, and a protocol error
/// what the server sent.
#[test]
fn a_database_failure_never_shows_the_dsn() {
    let dsn = format!("postgres://app:{}@db.internal/app", "hunter".repeat(2));
    let source = sqlx::Error::Configuration(dsn.clone().into());
    let connecting = StateDbError::Connect(source);
    let migrating = MigrateError::Execute(sqlx::Error::Protocol(dsn));
    for err in [connecting, StateDbError::Migrate(migrating)] {
        let err = boot_db_error(OwnDb::State, err);
        let shown = format!("{err:#} {}", diagnosed(&err).remedy);
        assert!(!shown.contains("hunter"), "{shown}");
        assert!(!shown.contains("db.internal"), "{shown}");
    }
}
