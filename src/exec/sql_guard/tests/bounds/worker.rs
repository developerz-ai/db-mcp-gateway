//! A long statement leaves its async worker to the other tasks on it, in turn
//! with the other long statements; one whose caller goes away while it waits
//! is never parsed.

use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::time::Duration;

use super::*;
use crate::exec::sql_guard::bounds::{off_the_worker, turns};
use crate::exec::sql_guard::hold::{Hold, hold};

const SOON: Duration = Duration::from_secs(10);
const HANDSHAKE: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(100);

/// The turns are one set for the whole process, so a test that asserts on all
/// of them runs alone in it. `bin/test` runs nextest, one process a test, but
/// `cargo test` shares one process across the module: without this the other
/// test's holds would shrink the set under this one.
static ALONE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Take our turn set exclusively. `bin/test` runs nextest (one process a
/// test), but `cargo test` shares one process across the module: another test
/// holding a turn would shrink the set under the bound and cancellation tests.
async fn alone() -> tokio::sync::MutexGuard<'static, ()> {
    ALONE.lock().await
}

/// Whether the runtime's one worker runs another task while `off_the_worker`
/// holds a statement of `bytes` bytes.
async fn another_task_runs_meanwhile(bytes: usize, wait: Duration) -> bool {
    let (ran, seen) = channel();
    let guarding = tokio::spawn(async move {
        tokio::spawn(async move { ran.send(()) });
        off_the_worker(bytes, move || seen.recv_timeout(wait)).await
    });
    match guarding.await.expect("the guard returns") {
        Ok(()) => true,
        Err(RecvTimeoutError::Timeout) => false,
        Err(RecvTimeoutError::Disconnected) => panic!("the other task was dropped"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn other_tasks_run_while_a_long_statement_is_guarded() {
    let _alone = alone().await;
    assert!(another_task_runs_meanwhile(MAX_SQL_BYTES, SOON).await);
    let short = Duration::from_millis(50);
    assert!(!another_task_runs_meanwhile(100, short).await);
}

fn long_statement(marker: &str) -> String {
    to_length(&format!("SELECT {marker}"), "+a", MAX_SQL_BYTES)
}

async fn guarded(sql: String) -> Result<Access, GuardError> {
    GuardedSql::parse_async(&sql, Access::ReadOnly)
        .await
        .map(|guarded| guarded.required_access())
}

#[tokio::test]
async fn a_long_statement_is_guarded_where_there_is_no_other_worker() {
    assert_eq!(guarded(long_statement("a")).await, Ok(Access::ReadOnly));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn a_long_statement_is_guarded_on_a_blocking_thread() {
    let sql = long_statement("a");
    let guarded = tokio::task::spawn_blocking(move || is_read_only(&sql));
    assert_eq!(guarded.await.expect("returns"), Ok(()));
}

/// The number of turns `bounds.rs` created. A permit acquired by another
/// task in this process is still a turn this test can get back, so the live
/// `available_permits()` can under-report; `ALONE` keeps other tests' holds out.
async fn turn_count() -> usize {
    let permit = turns()
        .acquire()
        .await
        .expect("the turn semaphore is never closed");
    drop(permit);
    // Nothing in this process holds a turn now: the semaphore is full.
    turns().available_permits()
}

/// A long statement announces that it is inside `off_the_worker` by sending a
/// release sender, then waits on that sender's receiver. The test holds every
/// receiver until it has counted the holders, so entry is a handshake, not a
/// matter of scheduling. Dropping a receiver releases its holder; dropping the
/// senders in the tasks guarantees no holder waits on a receiver we lost.
fn handshake_task(entry: Sender<Sender<()>>) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let (hold, release) = channel::<()>();
        off_the_worker(MAX_SQL_BYTES, move || {
            let _ = entry.send(hold);
            let _ = release.recv_timeout(SOON);
        })
        .await;
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn as_many_long_statements_are_guarded_at_once_as_there_are_turns() {
    let _alone = alone().await;
    let bound = turn_count().await;
    let (entry, entered) = channel();
    // One statement more than there are turns must wait while all turns are
    // held.
    let tasks: Vec<_> = (0..bound + 1)
        .map(|_| handshake_task(entry.clone()))
        .collect();
    drop(entry);
    // Receiving `bound` release senders proves `bound` statements are inside
    // their closures at once: none sends until it holds a turn, and none can
    // finish while its receiver is still held here. Serialization means this
    // times out, not a wall-clock overlap that a contended box can luck out of.
    let holders: Vec<_> = (0..bound)
        .map(|_| {
            entered
                .recv_timeout(HANDSHAKE)
                .expect("as many statements as there are turns run at once")
        })
        .collect();
    // The bound is an upper one too: another statement waits for a turn while
    // all `bound` turns are held and may not enter.
    assert!(
        matches!(entered.recv_timeout(QUIET), Err(RecvTimeoutError::Timeout)),
        "a statement ran while all {bound} turns were held"
    );

    // Dropping the receivers releases every holder. The queued statement gets
    // a turn, sends on the still-open channel (buffered for it), and leaves.
    // Joining is bounded: a perturbed bound cannot hang the whole suite here.
    drop(holders);
    for task in tasks {
        tokio::time::timeout(HANDSHAKE, task)
            .await
            .expect("guard finishes")
            .expect("guard succeeds");
    }
    drop(entered);
}

/// Every turn taken by a statement held in its parse.
async fn every_turn_held() -> (
    Vec<Hold>,
    Vec<tokio::task::JoinHandle<Result<Access, GuardError>>>,
) {
    let markers: Vec<_> = (0..turns().available_permits())
        .map(|i| format!("held_{i}_{}", uuid::Uuid::new_v4().simple()))
        .collect();
    let holds: Vec<_> = markers.iter().map(|marker| hold(marker)).collect();
    let tasks = markers
        .iter()
        .map(|marker| tokio::spawn(guarded(long_statement(marker))))
        .collect();
    let holds = tokio::task::spawn_blocking(move || {
        for hold in &holds {
            hold.entered.recv_timeout(SOON).expect("held");
        }
        holds
    })
    .await
    .expect("waits");
    (holds, tasks)
}

/// The test holds every turn, so it runs alone in the process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_whose_caller_leaves_while_it_waits_is_never_parsed() {
    let _alone = alone().await;
    let (holds, tasks) = every_turn_held().await;
    assert_eq!(turns().available_permits(), 0);

    let marker = format!("left_{}", uuid::Uuid::new_v4().simple());
    let left = hold(&marker);
    let waiting =
        tokio::time::timeout(Duration::from_millis(200), guarded(long_statement(&marker)));
    assert!(waiting.await.is_err(), "it waits for a turn");

    drop(holds);
    for task in tasks {
        assert_eq!(task.await.expect("returns"), Ok(Access::ReadOnly));
    }
    let never =
        tokio::task::spawn_blocking(move || left.entered.recv_timeout(Duration::from_secs(1)));
    assert_eq!(never.await.expect("waits"), Err(RecvTimeoutError::Timeout));
    // Its place in the queue is free again.
    let next = tokio::time::timeout(SOON, guarded(long_statement("next")));
    assert_eq!(next.await.expect("a turn"), Ok(Access::ReadOnly));
}
