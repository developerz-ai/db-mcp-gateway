use std::borrow::Cow;
use std::future::pending;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;
use crate::pg_error::tests::received;

/// A server error that carries nothing but its SQLSTATE.
#[derive(Debug)]
struct Coded(&'static str);

impl std::fmt::Display for Coded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Coded {}

impl sqlx::error::DatabaseError for Coded {
    fn message(&self) -> &str {
        self.0
    }
    fn code(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.0))
    }
    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }
    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }
    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }
}

fn coded(sqlstate: &'static str) -> sqlx::Error {
    sqlx::Error::Database(Box::new(Coded(sqlstate)))
}

#[tokio::test]
async fn a_call_that_never_answers_ends_as_a_timed_out_connection() {
    let hung = pending::<Result<(), sqlx::Error>>();
    let err = within(Duration::from_millis(10), hung).await.unwrap_err();
    assert_eq!(connect_error_class(&err), "io/TimedOut");
    assert!(is_connection_lost(&err));
}

#[tokio::test]
async fn only_what_waiting_can_cure_is_transient() {
    for (err, lost, transient) in [
        (gave_up(), true, true),
        (coded("57P01"), true, true),
        (coded("08006"), true, true),
        // A write met a standby.
        (coded("25006"), true, true),
        // A pooler that has no server, or was refused by it.
        (received("FATAL", "58000", false).await, true, true),
        (received("ERROR", "58000", false).await, true, true),
        (received("FATAL", "28P01", false).await, true, true),
        // The server ended the session: 25P03 is idle in a transaction.
        (received("FATAL", "25P03", true).await, true, true),
        // It let no new one in. That says nothing against the open ones.
        (received("FATAL", "28P01", true).await, false, false),
        (received("FATAL", "3D000", true).await, false, false),
        (received("FATAL", "53300", true).await, false, true),
        (received("ERROR", "58P01", true).await, false, false),
        (sqlx::Error::PoolTimedOut, false, true),
        (coded("55P03"), false, true),
        (coded("57014"), false, true),
        // A missing table, a missing privilege, a refusing trigger, shutdown.
        (coded("42P01"), false, false),
        (coded("42501"), false, false),
        (coded("P0001"), false, false),
        (sqlx::Error::PoolClosed, false, false),
    ] {
        assert_eq!(is_connection_lost(&err), lost, "{err:?}");
        assert_eq!(is_transient(&err), transient, "{err:?}");
    }
}

#[test]
fn jitter_stays_within_half_of_the_mean() {
    let mean = Duration::from_secs(4);
    for _ in 0..200 {
        let pause = jittered(mean);
        assert!(pause >= mean / 2 && pause <= mean * 3 / 2, "{pause:?}");
    }
}

/// Patience, not a number of tries, ends it; and the error is the server's,
/// so the log says what refused.
#[tokio::test]
async fn insisting_ends_with_the_patience_and_the_last_failure() {
    let tries = AtomicU32::new(0);
    let refused = insist("test", Duration::from_millis(400), || async {
        tries.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(coded("25006"))
    });
    // A call that ignored its patience would go on for good.
    let refused = tokio::time::timeout(Duration::from_secs(60), refused).await;
    let class = connect_error_class(&refused.expect("it gives up").unwrap_err());
    assert_eq!(class, "database/25006");
    // Pauses of 50-150 ms and 100-300 ms fit twice at least.
    assert!(tries.load(Ordering::SeqCst) >= 2);
}

#[tokio::test]
async fn a_sweep_rides_out_a_stall_and_gives_up_at_once_on_a_defect() {
    let tries = AtomicU32::new(0);
    let recovered = ride_out("test", || async {
        match tries.fetch_add(1, Ordering::SeqCst) {
            0 => Err(sqlx::Error::PoolTimedOut),
            _ => Ok(7),
        }
    })
    .await;
    assert_eq!(recovered.unwrap(), 7);
    assert_eq!(tries.load(Ordering::SeqCst), 2);

    let tries = AtomicU32::new(0);
    let refused = ride_out("test", || async {
        tries.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(coded("42P01"))
    })
    .await;
    assert!(refused.is_err());
    assert_eq!(tries.load(Ordering::SeqCst), 1);
}
