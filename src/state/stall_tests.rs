use std::borrow::Cow;
use std::future::pending;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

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

#[test]
fn only_what_waiting_can_cure_is_transient() {
    for (err, lost, transient) in [
        (gave_up(), true, true),
        (coded("57P01"), true, true),
        (coded("08006"), true, true),
        // A write met a standby.
        (coded("25006"), true, true),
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
    let started = Instant::now();
    let patience = Duration::from_millis(400);
    let refused = insist("test", patience, || async {
        tries.fetch_add(1, Ordering::SeqCst);
        Err::<(), _>(coded("25006"))
    })
    .await;
    let class = connect_error_class(&refused.unwrap_err());
    assert_eq!(class, "database/25006");
    assert!(started.elapsed() <= patience + Duration::from_millis(200));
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
