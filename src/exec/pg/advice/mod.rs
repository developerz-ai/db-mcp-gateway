//! What would make the caller's next statement right, attached to the refusal
//! of this one.
//!
//! An agent that is told only `column does not exist: emial` tries the next
//! guess, and the one after. The catalog knows the answer, so it is asked,
//! once, for what the refusal is about: the tables or columns named like the
//! one that does not exist, the signatures a function does have, the types on
//! the two sides of an operator, the labels of an enum. The columns are those
//! of the tables the statement reads: a like-named column of any other table
//! would send the caller to the same error again.
//!
//! Split by responsibility: `scan` and `sources` read the statement,
//! `trouble` says what is wrong with it, `lookup` asks the catalog, `suggest`
//! words the answer, `nearness` compares names and `names` spells them.
//!
//! The lookup is best-effort under its own small budget: a slow or failed one
//! leaves the advice that needs no catalog, never an error. It runs on the
//! connection the statement failed on, which is open, and holds no other: a
//! pool where every caller mistypes is no fuller for it.

mod lookup;
mod names;
mod nearness;
mod scan;
mod sources;
mod statement;
mod suggest;
mod trouble;

use std::time::Duration;

use sqlx::pool::PoolConnection;
use sqlx::postgres::Postgres;
use uuid::Uuid;

use super::super::rejection::DbRejection;
use super::cancel::{BackendTag, CancelOnDrop};
use super::error::error_kind;
use super::{POOL_ACQUIRE_TIMEOUT, PgAdapter};
use lookup::{Entry, LOOKUP_BUDGET};
use statement::Statement;
use suggest::advise;
use trouble::Trouble;

/// A longer statement is read off the async worker, as the SQL guard parses
/// one: a caller can have several refused at once.
const MAX_BYTES_ON_WORKER: usize = 2 * 1024;

/// Bound on each piece of work off the worker: reading a long statement, and
/// comparing the names and wording the answer.
const THINKING_BUDGET: Duration = Duration::from_millis(100);

impl PgAdapter {
    /// `rejection` of `sql`, the statement the target saw, with what is known
    /// to help. `conn` is a connection of the read tier, when the statement
    /// ran on one.
    pub(super) async fn advise(
        &self,
        conn: Option<PoolConnection<Postgres>>,
        rejection: DbRejection,
        sql: &str,
        request_id: Uuid,
    ) -> DbRejection {
        let Some(Case {
            statement,
            trouble,
            questions,
        }) = examine(&rejection, sql).await
        else {
            return rejection;
        };
        let found = if questions.is_empty() {
            Vec::new()
        } else {
            let lookup = self.look_up(conn, &questions, request_id);
            let found = tokio::time::timeout(LOOKUP_BUDGET, lookup).await;
            found.ok().flatten().unwrap_or_else(|| {
                tracing::debug!(%request_id, "the advice lookup gave up");
                Vec::new()
            })
        };
        // Comparing thousands of names is work for no async worker either.
        let advice = off_the_worker(move || advise(&trouble, &statement, &found))
            .await
            .unwrap_or_default();
        rejection
            .with_near_misses(advice.near_misses)
            .with_advice(&advice.hint, &self.read.role)
    }

    /// `None` when the catalog could not be asked.
    async fn look_up(
        &self,
        conn: Option<PoolConnection<Postgres>>,
        questions: &[String],
        request_id: Uuid,
    ) -> Option<Vec<Entry>> {
        let tier = &self.read;
        // The caller's share is already counted for the connection it brings.
        let _slot = match conn {
            Some(_) => None,
            None => tier.callers.take(POOL_ACQUIRE_TIMEOUT).await.ok()?,
        };
        let mut conn = match conn {
            Some(conn) => conn,
            None => self.checkout(tier, request_id).await.ok()?.0,
        };
        let tag = BackendTag::for_request(request_id);
        let mut cancel =
            CancelOnDrop::armed(tier.cancel_pool.clone(), tag.clone(), self.detached.clone());
        let found = lookup::ask(&mut conn, &tag, questions).await;
        cancel.disarm();
        found
            .inspect_err(|err| {
                // Not a warning: the call has its answer without it.
                tracing::debug!(%request_id, error_kind = error_kind(err), "advice lookup failed");
            })
            .ok()
    }
}

/// A refused statement: what is wrong with it, and the catalog queries that
/// could tell what would be right.
struct Case {
    statement: Statement,
    trouble: Trouble,
    questions: Vec<String>,
}

impl Case {
    /// `None` when nothing here can help with `rejection`.
    fn of(rejection: &DbRejection, sql: &str) -> Option<Self> {
        let statement = Statement::read(sql);
        let trouble = Trouble::of(rejection, &statement, sql)?;
        let questions = trouble.questions(&statement);
        Some(Self {
            statement,
            trouble,
            questions,
        })
    }
}

/// [`Case::of`], for a long `sql` off the async worker.
async fn examine(rejection: &DbRejection, sql: &str) -> Option<Case> {
    if sql.len() <= MAX_BYTES_ON_WORKER {
        return Case::of(rejection, sql);
    }
    let (rejection, sql) = (rejection.clone(), sql.to_owned());
    off_the_worker(move || Case::of(&rejection, &sql))
        .await
        .flatten()
}

/// `work` on the blocking pool, or nothing after [`THINKING_BUDGET`].
async fn off_the_worker<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let done = tokio::task::spawn_blocking(work);
    tokio::time::timeout(THINKING_BUDGET, done).await.ok()?.ok()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::statement::tests::at_the_cap;
    use super::*;

    /// Whether another task gets the runtime's only thread while the refusal
    /// of `sql` is examined.
    async fn lets_others_run(sql: &str) -> bool {
        let ran = Arc::new(AtomicBool::new(false));
        let other = tokio::spawn({
            let ran = Arc::clone(&ran);
            async move { ran.store(true, Ordering::Relaxed) }
        });
        let rejection = DbRejection::new("42703", "m", "app").with_position(Some(8));
        // Not the answer: a loaded machine may take longer than the budget.
        let _ = examine(&rejection, sql).await;
        let meanwhile = ran.load(Ordering::Relaxed);
        other.await.expect("the other task");
        meanwhile
    }

    #[tokio::test]
    async fn a_long_statement_is_examined_off_the_worker() {
        assert!(!lets_others_run("SELECT emial FROM users").await);
        let sql = at_the_cap("SELECT emial FROM users", "");
        // Done before it was first awaited, it lets nobody run: try again.
        for _ in 0..20 {
            if lets_others_run(&sql).await {
                return;
            }
        }
        panic!("it holds the worker");
    }
}
