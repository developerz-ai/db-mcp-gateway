//! What kept a read that ran out of its time: the table its plan spends most
//! of the work on, and the indexes a filter there could use. An agent that is
//! told only `timeout` guesses at a narrower statement, and often runs into
//! the next one.
//!
//! Best effort, and paid for by a call that has failed already: one plain
//! `EXPLAIN`, which runs nothing, and one question of the catalog, on a
//! connection of the read tier in a read-only transaction like the read's own.
//! All of it has [`BUDGET`]; whatever goes wrong, the call is answered as it
//! would have been. Nothing of the plan is told but whose table it reads, and
//! only of one the role may read itself.

use std::time::Duration;

use sqlx::postgres::PgRow;
use sqlx::{Executor, PgConnection, Row};

use super::super::adapter::effective_timeout_ms;
use super::super::query::{ExecQuery, QueryParam};
use super::super::sql_guard::Access;
use super::advice::{literal, names};
use super::cancel::{BackendTag, CancelOnDrop};
use super::catalog_full::index_is_seen;
use super::describe::typed;
use super::error::error_kind;
use super::params::{Asked, bound_query, params_of};
use super::plan::{Scan, scans};
use super::run::open_transaction;
use super::{POOL_ACQUIRE_TIMEOUT, PgAdapter};

/// Connection included. The transport's bound on a call has room for it.
pub(super) const BUDGET: Duration = Duration::from_secs(1);
/// Each statement's on the target.
const STATEMENT_TIMEOUT_MS: u32 = 800;

/// The part of a plan's cost below which a table is not what takes the time.
const TELLING_SHARE: f64 = 0.1;
/// Fewer rows read than that are not, either, whatever they cost.
const MANY_ROWS: f64 = 10_000.0;

/// Relations asked about: a table can have thousands of partitions.
const MAX_SCANS: usize = 200;

impl PgAdapter {
    pub(super) async fn look_why_slow(
        &self,
        query: &ExecQuery<'_>,
        params: &[QueryParam],
    ) -> Option<String> {
        if query.access != Access::ReadOnly {
            return None;
        }
        let looked = tokio::time::timeout(BUDGET, self.costliest_table(query, params)).await;
        looked.ok().flatten()?.told()
    }

    async fn costliest_table(
        &self,
        query: &ExecQuery<'_>,
        params: &[QueryParam],
    ) -> Option<Costliest> {
        let (tier, request_id) = (&self.read, query.request_id);
        let _slot = tier.callers.take(POOL_ACQUIRE_TIMEOUT).await.ok()?;
        let (mut conn, _) = self.checkout(tier, request_id).await.ok()?;
        let timeout_ms = effective_timeout_ms(query.statement_timeout_ms);
        let explain = ExecQuery {
            sql: &format!("EXPLAIN (VERBOSE, FORMAT JSON) {}", query.sql),
            binds: &[],
            statement_timeout_ms: Some(timeout_ms.min(STATEMENT_TIMEOUT_MS)),
            ..*query
        };
        let params = params_of(query.sql, params);
        let tag = BackendTag::for_request(request_id);
        let mut cancel =
            CancelOnDrop::armed(tier.cancel_pool.clone(), tag.clone(), self.detached.clone());
        let looked = look(&mut conn, &explain, &params, &tag).await;
        cancel.disarm();
        looked
            .inspect_err(|err| {
                // Not a warning: the call has its answer without it.
                tracing::debug!(%request_id, error_kind = error_kind(err), "no plan of a slow read");
            })
            .ok()
            .flatten()
    }
}

/// The transaction is dropped, not ended: the connection's reset rolls it back
/// while the caller has its answer.
async fn look(
    conn: &mut PgConnection,
    explain: &ExecQuery<'_>,
    params: &[Asked<'_>],
    tag: &BackendTag,
) -> Result<Option<Costliest>, sqlx::Error> {
    let mut tx = open_transaction(conn, explain, tag).await?;
    let params = typed(&mut tx, explain, tag, params).await?;
    let plan = bound_query(sqlx::AssertSqlSafe(explain.sql), &[], &params)
        .fetch_one(&mut *tx)
        .await?;
    // As it was sent: how large it is decides whether it is parsed.
    let Some(question) = question(&scans(plan.try_get_unchecked(0)?)) else {
        return Ok(None);
    };
    let found = (&mut *tx)
        .fetch_optional(sqlx::AssertSqlSafe(question))
        .await?;
    found.as_ref().map(Costliest::of).transpose()
}

/// Which table `scans` are most the work of, all partitions of one together,
/// and its indexes. It has no row when that table is not telling or not the
/// role's to read. `None` when a relation has a name that cannot be asked.
fn question(scans: &[Scan]) -> Option<String> {
    // `name`, for YugabyteDB finds no collation to compare a `text` with one.
    let listed: Option<Vec<String>> = scans
        .iter()
        .take(MAX_SCANS)
        .map(|scan| {
            let (schema, relation) = (literal(&scan.schema)?, literal(&scan.relation)?);
            let Scan {
                share,
                whole,
                runs,
                rows,
                ..
            } = scan;
            Some(format!(
                "({schema}::name, {relation}::name, {share}::float8, {whole}, {runs}::float8, \
                 {rows}::float8)"
            ))
        })
        .collect();
    let listed = listed.filter(|listed| !listed.is_empty())?.join(", ");
    let most = names::MAX_LISTED + 1;
    let index_is_seen = index_is_seen!();
    Some(format!(
        "SELECT quote_ident(n.nspname) || '.' || quote_ident(c.relname), \
           t.whole, t.size::float8, t.runs, t.rows, \
           ARRAY(SELECT substring(pg_get_indexdef(i.indexrelid) \
               FROM ' USING (?:btree |lsm )?(.*)$') \
             FROM pg_index i WHERE i.indrelid = c.oid AND i.indisvalid AND {index_is_seen} \
             ORDER BY i.indexrelid LIMIT {most}) \
         FROM (SELECT coalesce(pg_partition_root(c.oid)::oid, c.oid) AS oid, \
             sum(s.share) AS share, bool_or(s.whole) AS whole, max(s.runs) AS runs, \
             sum(s.rows) AS rows, sum(c.reltuples) FILTER (WHERE c.reltuples > 0) AS size \
           FROM (VALUES {listed}) AS s(schema, relation, share, whole, runs, rows) \
             JOIN pg_namespace n ON n.nspname = s.schema \
             JOIN pg_class c ON c.relnamespace = n.oid AND c.relname = s.relation \
           GROUP BY 1 ORDER BY 2 DESC LIMIT 1) AS t \
           JOIN pg_class c ON c.oid = t.oid JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE t.share >= {TELLING_SHARE} AND has_schema_privilege(n.oid, 'USAGE') \
           AND has_any_column_privilege(c.oid, 'SELECT')"
    ))
}

#[derive(Debug)]
struct Costliest {
    name: String,
    /// Read from end to end, and not by an index.
    whole: bool,
    /// Rows it holds, when it was ever analyzed.
    size: Option<f64>,
    /// How often it is read.
    runs: f64,
    /// Rows the planner expects of it.
    rows: f64,
    /// What each index is on, as its definition has it.
    indexes: Vec<String>,
}

impl Costliest {
    fn of(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            name: row.try_get(0)?,
            whole: row.try_get(1)?,
            size: row.try_get(2)?,
            runs: row.try_get(3)?,
            rows: row.try_get(4)?,
            indexes: row.try_get(5)?,
        })
    }

    /// `None` when so little is read that the time went elsewhere.
    fn told(&self) -> Option<String> {
        let name = &self.name;
        let read = if self.whole {
            self.size.map(|size| size * self.runs)
        } else {
            Some(self.rows)
        };
        if read.is_some_and(|rows| rows < MANY_ROWS) {
            return None;
        }
        let what = if self.whole {
            let size = self
                .size
                .map(|size| format!(" (about {} rows)", about(size)));
            let often = (self.runs >= 2.0).then(|| format!(" about {} times", about(self.runs)));
            format!(
                "it reads all of {name}{}{}",
                size.unwrap_or_default(),
                often.unwrap_or_default()
            )
        } else {
            let rows = about(self.rows);
            format!("it spends its time in {name}, of which it reads about {rows} rows by an index")
        };
        let indexes = names::list(self.indexes.iter().map(String::as_str), INDEX_LISTS);
        let next = match (self.indexes.is_empty(), self.whole) {
            (true, _) => "there is no index on it for a filter to use".to_owned(),
            (false, true) => {
                format!("filter on an indexed column, the first of any of these: {indexes}")
            }
            (false, false) => format!("filter on more of an index: {indexes}"),
        };
        Some(format!("{what}; {next}"))
    }
}

/// Of the room [`names::list`] has for this many lists, the indexes get one's:
/// 400 bytes.
const INDEX_LISTS: usize = 4;

/// `48_213_400` as `48 million`.
fn about(count: f64) -> String {
    let units = [(1e9, "billion"), (1e6, "million"), (1e3, "thousand")];
    let (unit, name) = match units.iter().find(|(unit, _)| count >= *unit) {
        Some((unit, name)) => (*unit, format!(" {name}")),
        None => (1.0, String::new()),
    };
    let decimals = usize::from(count / unit < 9.95);
    let number = format!("{:.decimals$}", count / unit);
    format!("{}{name}", number.trim_end_matches(".0"))
}

#[cfg(test)]
#[path = "slow_tests.rs"]
mod tests;
