//! What would make the caller's next statement right, attached to the refusal
//! of this one.
//!
//! An agent that is told only `column does not exist: emial` tries the next
//! guess, and the one after. The catalog knows the answer, so it is asked,
//! once, for what the refusal is about: the tables or columns named like the
//! one that does not exist, the signatures a function does have, the types on
//! the two sides of an operator, the labels of an enum. The columns are those
//! of the tables that can be named at the place of the error: a like-named
//! column of any other table would send the caller to the same error again.
//!
//! Split by responsibility: `scan` and `sources` read the statement by its
//! `keywords`, `reads` says which columns it can reach, `trouble` what is wrong
//! with it, `lookup` and `nearby` ask the catalog, `suggest` and `types` word
//! the answer, `casts` finds the cast a mismatch needs, spelled by `sides`,
//! `nearness` compares names and `names` lists them.
//!
//! The lookup is best-effort under its own small budget: a slow or failed one
//! leaves the advice that needs no catalog, never an error. A read's runs on
//! the connection the statement failed on, which is open, and holds no other:
//! a pool where every caller mistypes is no fuller for it.
//!
//! Everything else is done where the refusal is answered, with no thread of
//! its own and no deadline: a statement is read once from end to end, and the
//! target sends no more names than can be compared at once. So nothing is
//! left at work when the caller is gone.

mod casts;
mod keywords;
mod lookup;
pub(super) mod names;
mod nearby;
mod nearness;
mod reads;
pub(super) mod scan;
mod sides;
mod sources;
mod statement;
mod suggest;
#[cfg(test)]
mod trivia_tests;
mod trouble;
mod types;

use sqlx::pool::PoolConnection;
use sqlx::postgres::Postgres;
use uuid::Uuid;

use super::super::rejection::DbRejection;
use super::cancel::{BackendTag, CancelOnDrop};
use super::error::error_kind;
use super::{POOL_ACQUIRE_TIMEOUT, PgAdapter};
pub(super) use lookup::literal;
use lookup::{Entry, LOOKUP_BUDGET};
use statement::Statement;
use suggest::advise;
use trouble::Trouble;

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
        let Some(position) = rejection.position() else {
            return rejection;
        };
        let statement = Statement::read(sql, position);
        let Some(trouble) = Trouble::of(&rejection, &statement, sql) else {
            return rejection;
        };
        let questions = trouble.questions(&statement);
        let mut found = Vec::new();
        if !questions.is_empty() {
            let lookup = self.look_up(conn, &questions, request_id, &mut found);
            let answered = tokio::time::timeout(LOOKUP_BUDGET, lookup).await;
            if answered.ok().flatten().is_none() {
                tracing::debug!(%request_id, "the advice lookup gave up");
            }
        }
        let advice = advise(&trouble, &statement, &found);
        rejection
            .with_near_misses(advice.near_misses)
            .with_advice(&advice.hints, &self.read.role)
    }

    /// `None` when the catalog could not be asked, or not all of it: `found`
    /// is what it answered until then.
    async fn look_up(
        &self,
        conn: Option<PoolConnection<Postgres>>,
        questions: &[String],
        request_id: Uuid,
        found: &mut Vec<Entry>,
    ) -> Option<()> {
        let tier = &self.read;
        // The caller's share is already counted for the connection it brings.
        let own_path = conn.is_some();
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
        let asked = lookup::ask(&mut conn, &tag, own_path, questions, found).await;
        cancel.disarm();
        asked
            .inspect_err(|err| {
                // Not a warning: the call has its answer without it.
                tracing::debug!(%request_id, error_kind = error_kind(err), "advice lookup failed");
            })
            .ok()
    }
}
