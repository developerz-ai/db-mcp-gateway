//! Whom a Postgres error is about: the statement, or the session and whatever
//! stands between the gateway and the server. A pooler answers for a server it
//! cannot reach with an error of its own, under a SQLSTATE that a statement
//! can get as well. Two things tell them apart on the wire. `FATAL` and
//! `PANIC` end the session, which no statement's own error does. And Postgres
//! names the place in its source in every error, a pooler none.
//!
//! The target side and the state side both ask here.

use sqlx::error::DatabaseError;
use sqlx::postgres::{PgDatabaseError, PgSeverity};

/// Whether an error the SQLSTATE alone would blame on the statement is a
/// pooler's, or the end of the session: any `FATAL` (pgcat's answer for every
/// failure of its own is a `FATAL` `58000`; PgBouncer passes on the server's
/// refusal of *its* login as one), and class `58`, system error, unless the
/// server raised it for the statement.
pub(crate) fn not_the_statements(db: &dyn DatabaseError) -> bool {
    let system_error = db.code().is_some_and(|code| code.starts_with("58"));
    is_fatal(db) || (system_error && !judges_a_statement(db))
}

/// Whether the server raised this error for a statement and the session goes
/// on.
pub(crate) fn judges_a_statement(db: &dyn DatabaseError) -> bool {
    !is_fatal(db) && has_source_location(db)
}

/// Whether the server itself raised it, not a pooler answering for one.
pub(crate) fn has_source_location(db: &dyn DatabaseError) -> bool {
    db.try_downcast_ref::<PgDatabaseError>()
        .is_some_and(|db| db.file().is_some() || db.routine().is_some())
}

/// `FATAL` and `PANIC` end the session.
pub(crate) fn is_fatal(db: &dyn DatabaseError) -> bool {
    db.try_downcast_ref::<PgDatabaseError>()
        .is_some_and(|db| matches!(db.severity(), PgSeverity::Fatal | PgSeverity::Panic))
}

#[cfg(test)]
pub(crate) mod tests {
    use sqlx::postgres::PgConnectOptions;
    use sqlx::{Connection, PgConnection};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// The error the driver makes of `severity` and `sqlstate` off the wire,
    /// with a source location when it is the `server`'s own.
    pub(crate) async fn received(severity: &str, sqlstate: &str, server: bool) -> sqlx::Error {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let location = if server { "Fpostgres.c\0Rfn\0" } else { "" };
        let fields = format!("S{severity}\0V{severity}\0C{sqlstate}\0Mno\0{location}\0");
        let length = u32::try_from(fields.len() + 4).unwrap().to_be_bytes();
        let answer = [b"E", &length[..], fields.as_bytes()].concat();
        let refuse = async {
            let (mut client, _) = listener.accept().await.unwrap();
            let _ = client.read(&mut [0; 1024]).await;
            client.write_all(&answer).await.unwrap();
            client
        };
        let options = PgConnectOptions::new_without_pgpass()
            .host("127.0.0.1")
            .port(port)
            .username("anyone")
            .ssl_mode(sqlx::postgres::PgSslMode::Disable);
        let (refused, _client) = tokio::join!(PgConnection::connect_with(&options), refuse);
        refused.expect_err("the server refused")
    }

    #[tokio::test]
    async fn a_poolers_error_and_the_end_of_a_session_are_not_the_statements() {
        for (severity, sqlstate, server, expected) in [
            // pgcat, PgBouncer relaying a refused login, Odyssey.
            ("FATAL", "58000", false, true),
            ("FATAL", "3D000", false, true),
            ("FATAL", "08P01", false, true),
            ("ERROR", "58000", false, true),
            // The server ends the session itself.
            ("FATAL", "57P01", true, true),
            ("PANIC", "XX000", true, true),
            // The statement's own: a file it asked for is not there.
            ("ERROR", "58P01", true, false),
            ("ERROR", "42P01", true, false),
        ] {
            let err = received(severity, sqlstate, server).await;
            let db = err.as_database_error().expect("a database error");
            let label = format!("{severity} {sqlstate}, from the server: {server}");
            assert_eq!(not_the_statements(db), expected, "{label}");
            assert_eq!(has_source_location(db), server, "{label}");
        }
    }
}
