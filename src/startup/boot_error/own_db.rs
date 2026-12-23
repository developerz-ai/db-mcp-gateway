//! Why one of the gateway's own databases stopped the boot: no connection to
//! it, or a migration it did not take.

use std::error::Error;
use std::fmt;

use db_mcp_gateway::state::{StateDbError, StillMigrating, connect_error_class};
use sqlx::migrate::MigrateError;
use sqlx::postgres::{PgDatabaseError, PgSeverity};

use super::Diagnosis;

/// Which of them, and what the connection was for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnDb {
    State,
    StateBackground,
    StateListener,
    MysqlPermissions,
}

impl OwnDb {
    /// The variable with its connection URL.
    const fn variable(self) -> &'static str {
        match self {
            Self::State | Self::StateBackground | Self::StateListener => "STATE_DB_URL",
            Self::MysqlPermissions => "PERMISSIONS_DB_DSN",
        }
    }

    /// The URL's options about TLS.
    const fn tls_options(self) -> &'static str {
        match self {
            Self::State | Self::StateBackground | Self::StateListener => {
                "`sslmode` and `sslrootcert`"
            }
            Self::MysqlPermissions => "`ssl-mode` and `ssl-ca`",
        }
    }
}

impl fmt::Display for OwnDb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::State => "state DB",
            Self::StateBackground => "state DB background pool",
            Self::StateListener => "permissions listener",
            Self::MysqlPermissions => "mysql permissions store",
        })
    }
}

/// No connection, or one that broke. Source-free on purpose: `sqlx::Error`'s
/// `Display` can embed the DSN, and with it the password, when the URL is
/// malformed or auth is rejected (CLAUDE.md non-negotiable #1). `class` is what
/// escapes instead ([`connect_error_class`]): it tells an unreachable host from
/// a refused login, in the log and in the GlitchTip issue title alike.
#[derive(Debug, thiserror::Error)]
#[error("{db}: {what} ({class}; DSN withheld)")]
struct NoConnection {
    db: OwnDb,
    what: &'static str,
    class: String,
}

/// How long boot tries to migrate has nothing to do with how long it was told
/// to wait for its first connection.
const LOST_MIGRATING: &str = "no connection to migrate on";

/// What a migration fails with names versions and what the server said, never
/// a credential, so it is surfaced in full for operator debugging.
#[derive(Debug, thiserror::Error)]
#[error("{db}: migrations failed")]
struct MigrationFailed {
    db: OwnDb,
    #[source]
    source: MigrateError,
}

/// Collapse a boot-time database bring-up failure into a credential-free
/// error.
pub(crate) fn boot_db_error(db: OwnDb, err: StateDbError) -> anyhow::Error {
    let (source, what) = match err {
        StateDbError::Connect(source) => (source, "failed to connect"),
        StateDbError::Migrate(
            MigrateError::Execute(source) | MigrateError::ExecuteMigration(source, _),
        ) if is_of_the_connection(&source) => (source, LOST_MIGRATING),
        StateDbError::Migrate(source) => return MigrationFailed { db, source }.into(),
    };
    let class = connect_error_class(&source);
    NoConnection { db, what, class }.into()
}

/// Whether a statement failed for its connection rather than for itself. A
/// refused login names the host, the user and the database: on Postgres it is
/// a `FATAL` whatever its SQLSTATE, and no migration's own error is one.
fn is_of_the_connection(err: &sqlx::Error) -> bool {
    match err {
        sqlx::Error::Database(db) => {
            let ends_the_session = db
                .try_downcast_ref::<PgDatabaseError>()
                .is_some_and(|db| matches!(db.severity(), PgSeverity::Fatal | PgSeverity::Panic));
            ends_the_session
                || db.code().is_some_and(|code| {
                    is_away(&code) || code.starts_with("28") || code == "3D000" // the login
                })
        }
        sqlx::Error::Io(_)
        | sqlx::Error::Tls(_)
        | sqlx::Error::Protocol(_)
        | sqlx::Error::PoolTimedOut
        | sqlx::Error::PoolClosed
        | sqlx::Error::WorkerCrashed => true,
        _ => false,
    }
}

/// The SQLSTATEs of a server that starts, stops or is full. Postgres' 53300
/// and 57P03 seldom come this far: the driver tries again until the time is up,
/// and then says only that.
fn is_away(sqlstate: &str) -> bool {
    matches!(
        sqlstate,
        "53300" | "57P01" | "57P02" | "57P03" | "57P05" | "08004" | "08S01"
    )
}

pub(super) fn diagnose(source: &(dyn Error + 'static)) -> Option<Diagnosis> {
    let (code, remedy) = if let Some(failed) = source.downcast_ref::<MigrationFailed>() {
        of_migration(failed)
    } else {
        of_connection(source.downcast_ref::<NoConnection>()?)
    };
    Some(Diagnosis { code, remedy })
}

/// Each remedy names all that its class can stand for.
fn of_connection(NoConnection { db, what, class }: &NoConnection) -> (&'static str, String) {
    let variable = db.variable();
    // `database/28P01`, `io/TimedOut`: the kind, then its detail.
    match class.split_once('/').unwrap_or((class, "")) {
        ("io", "ReadOnlyFilesystem") => (
            "database_read_only",
            format!(
                "The database answered and takes no writes: {variable} leads to a standby, or \
                 writes are turned off. After a failover, check where its host name points."
            ),
        ),
        ("configuration", _) => (
            "database_url_invalid",
            format!(
                "{variable} cannot be used as it is: percent-encode reserved characters in its \
                 user name and password, and check its options and the client key it names, if any."
            ),
        ),
        ("database", sqlstate) if !is_away(sqlstate) => (
            "database_refused",
            format!(
                "The database answered and refused; `cause` has its SQLSTATE. 28P01 or 28000: the \
                 user, its password, or where it may connect from. 3D000, 42501 or 42000: the \
                 database name, or the right to use it. Check them in {variable}, and for any \
                 other code the database's own log."
            ),
        ),
        ("tls", _) => (
            "database_tls_failed",
            format!(
                "TLS with the database failed: check {} in {variable} against what it offers, \
                 whether it speaks TLS at all and the certificate it presents.",
                db.tls_options()
            ),
        ),
        _ => (
            "database_unreachable",
            format!(
                "No connection came about in time, or it broke. Either nothing answers at the \
                 address in {variable}, or not the database: check the host, port, DNS and network \
                 policy. Or it is starting, stopping, out of connections (`max_connections`) or \
                 too slow: check its own log. A certificate file the URL names has to exist.{}",
                match db {
                    OwnDb::State if *what != LOST_MIGRATING => {
                        " STATE_DB_CONNECT_TIMEOUT_SECONDS sets how long boot tries."
                    }
                    _ => "",
                }
            ),
        ),
    }
}

fn of_migration(MigrationFailed { db, source }: &MigrationFailed) -> (&'static str, String) {
    if let Some(remedy) = waited_for_a_lock(source) {
        return ("migration_blocked", remedy.to_owned());
    }
    let remedy = match source {
        MigrateError::Execute(_) | MigrateError::ExecuteMigration(..) => format!(
            "The database did not take a migration, and `cause` says why. Denied (SQLSTATE 42501, \
             on MySQL `command denied`): the role in {} does not own the schema, so run the \
             migrations as the owner before the rollout. Otherwise remove what stands in the way, \
             such as a full disk or a limit set on the role, and start again.",
            db.variable()
        ),
        MigrateError::Dirty(_) => "An earlier migration stopped half-way, and this database does \
             not undo one. Restore the backup from before the upgrade, or undo by hand what the \
             migration did and delete its row from `_sqlx_migrations`; then start again."
            .to_owned(),
        _ => "A migration that ran here is not the one this image has: the schema came from \
              another build. Run a released image."
            .to_owned(),
    };
    ("migration_failed", remedy)
}

/// What to do when the migration's `lock_timeout` ran out (SQLSTATE 55P03).
/// Before the first migration, the lock is the migrator's own. On MySQL that
/// is the only one with a limit.
fn waited_for_a_lock(err: &MigrateError) -> Option<&'static str> {
    let (source, remedy) = match err {
        MigrateError::Source(why) if why.is::<StillMigrating>() => {
            return Some(
                "Another replica was still migrating after the minute boot waited. Let it finish, \
                 then start again. Do not end its session: this database does not undo a \
                 migration that is cut off.",
            );
        }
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

#[cfg(test)]
#[path = "own_db_tests.rs"]
mod tests;
