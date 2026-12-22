//! A long statement leaves its async worker to the other tasks on it, in turn
//! with the other long statements; one whose caller goes away while it waits
//! is never parsed.

use std::sync::mpsc::{RecvTimeoutError, channel, sync_channel};
use std::task::Poll;
use std::time::{Duration, Instant};

use super::*;
use crate::exec::sql_guard::hold::{Hold, hold};
use crate::exec::sql_guard::turns::{PARSER_THREADS, off_the_worker};

const SOON: Duration = Duration::from_secs(10);
/// Whether the runtime's one worker runs another task while `off_the_worker`
/// holds a statement of `bytes` bytes.
async fn another_task_runs_meanwhile(bytes: usize, wait: Duration) -> bool {
    let (ran, seen) = channel();
    let guarding = tokio::spawn(async move {
        tokio::spawn(async move { ran.send(()) });
        off_the_worker(None, bytes, move || seen.recv_timeout(wait)).await
    });
    match guarding.await.expect("the guard returns") {
        Ok(()) => true,
        Err(RecvTimeoutError::Timeout) => false,
        Err(RecvTimeoutError::Disconnected) => panic!("the other task was dropped"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn other_tasks_run_while_a_long_statement_is_guarded() {
    assert!(another_task_runs_meanwhile(MAX_SQL_BYTES, SOON).await);
    let short = Duration::from_millis(50);
    assert!(!another_task_runs_meanwhile(100, short).await);
}

/// Of a list, which costs little to walk in any build.
fn long_statement(marker: &str) -> String {
    to_length(&format!("SELECT {marker}"), ",a", MAX_SQL_BYTES)
}

async fn guarded(sql: String) -> Result<Access, Refusal> {
    GuardedSql::parse_async(&sql, Access::ReadOnly)
        .await
        .map(|guarded| guarded.required_access())
        .map_err(Refusal::from)
}

#[tokio::test]
async fn a_long_statement_is_guarded_where_there_is_no_other_worker() {
    assert_eq!(guarded(long_statement("a")).await, Ok(Access::ReadOnly));
}

/// A panic is the caller's, and the thread it had takes the next statement.
#[tokio::test]
async fn a_panic_on_a_parser_thread_reaches_the_caller() {
    for _ in 0..=PARSER_THREADS {
        let caller = tokio::spawn(off_the_worker(None, MAX_SQL_BYTES, || {
            std::panic::resume_unwind(Box::new("from the guard"));
        }));
        let panic = caller.await.expect_err("panics").into_panic();
        assert_eq!(panic.downcast_ref(), Some(&"from the guard"));
    }
    assert_eq!(guarded(long_statement("a")).await, Ok(Access::ReadOnly));
}

/// Serialize tests that occupy the parser threads for their entire bodies.
async fn take_turns_alone() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    LOCK.lock().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn as_many_long_statements_are_guarded_at_once_as_there_are_turns() {
    let _alone = take_turns_alone().await;
    let (entered, occupied) = sync_channel(PARSER_THREADS);
    let mut tasks = Vec::new();
    let mut releases = Vec::new();
    for _ in 0..PARSER_THREADS {
        let entered = entered.clone();
        let (release, freed) = sync_channel::<()>(1);
        releases.push(release);
        tasks.push(tokio::spawn(off_the_worker(
            None,
            MAX_SQL_BYTES,
            move || {
                entered.send(()).expect("the test is still collecting");
                let _ = freed.recv();
            },
        )));
    }
    let mut holders = 0;
    let deadline = Instant::now() + SOON;
    while holders < PARSER_THREADS {
        match occupied.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(()) => holders += 1,
            Err(RecvTimeoutError::Timeout) => {
                panic!("only {holders} of {PARSER_THREADS} statements ran at once");
            }
            Err(RecvTimeoutError::Disconnected) => {
                panic!("a holder left before the test released it");
            }
        }
    }

    // Queued by the first poll; every thread is held, so it cannot have run.
    let (ran, extra_ran) = channel();
    let extra = off_the_worker(None, MAX_SQL_BYTES, move || ran.send(()));
    tokio::pin!(extra);
    assert!(matches!(futures::poll!(&mut extra), Poll::Pending));
    let early = extra_ran.recv_timeout(Duration::from_millis(200));
    assert_eq!(early, Err(RecvTimeoutError::Timeout));

    for release in releases {
        let _ = release.send(());
    }
    for task in tasks {
        task.await.expect("returns");
    }
    extra.await.expect("runs once a thread is free");
}

/// Every turn taken by a statement held in its parse.
async fn every_turn_held() -> (
    Vec<Hold>,
    Vec<tokio::task::JoinHandle<Result<Access, Refusal>>>,
) {
    let markers: Vec<_> = (0..PARSER_THREADS)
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

/// The test holds every turn, so it runs alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_statement_whose_caller_leaves_while_it_waits_is_never_parsed() {
    let _alone = take_turns_alone().await;
    let (holds, tasks) = every_turn_held().await;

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

async fn guarded_for(caller: &'static str, sql: String) -> Result<Access, Refusal> {
    GuardedSql::parse_async_for(caller, &sql, Access::ReadOnly)
        .await
        .map(|guarded| guarded.required_access())
        .map_err(Refusal::from)
}

/// Even when the first is still parsing for a caller that went away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_callers_long_statements_leave_a_thread_to_the_other_callers() {
    let _alone = take_turns_alone().await;
    let markers = [(); PARSER_THREADS].map(|()| format!("share_{}", uuid::Uuid::new_v4().simple()));
    let holds = markers.clone().map(|marker| hold(&marker));
    let own = markers.map(|marker| tokio::spawn(guarded_for("one", long_statement(&marker))));
    let started = |holds: &[Hold]| holds.iter().position(|h| h.entered.try_recv().is_ok());
    let deadline = Instant::now() + SOON;
    let first = loop {
        if let Some(first) = started(&holds) {
            break first;
        }
        assert!(Instant::now() < deadline, "none of them started");
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    own[first].abort();

    let other = tokio::time::timeout(SOON, guarded_for("another", long_statement("other")));
    let other = other.await.expect("a thread is left");
    assert_eq!(other, Ok(Access::ReadOnly));
    assert_eq!(started(&holds), None, "one caller had a second thread");

    drop(holds);
    for (at, task) in own.into_iter().enumerate() {
        if at != first {
            assert_eq!(task.await.expect("returns"), Ok(Access::ReadOnly));
        }
    }
}

/// The threads outlive every runtime that waits on them: shutting one down
/// does not wait for the statement.
#[test]
fn a_runtime_shuts_down_while_its_statement_is_guarded() {
    let marker = format!("shut_{}", uuid::Uuid::new_v4().simple());
    let held = hold(&marker);
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    runtime.spawn(guarded(long_statement(&marker)));
    held.entered.recv_timeout(SOON).expect("held");

    let (done, down) = channel();
    std::thread::spawn(move || {
        drop(runtime);
        done.send(())
    });
    assert_eq!(down.recv_timeout(SOON), Ok(()), "the shutdown waits");
}
