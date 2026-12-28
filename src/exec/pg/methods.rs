//! The [`DbAdapter`] methods: each picks a tier and the SQL to run on it.

use std::time::Instant;

use async_trait::async_trait;
use uuid::Uuid;

use super::super::adapter::{DbAdapter, ExecError, ExecResult};
use super::super::query::{
    ActivityQuery, ExecQuery, ExplainQuery, QueryParam, SampleQuery, SchemaQuery, TableStatsQuery,
};
use super::super::rejection::DbRejection;
use super::super::sql_guard::Access;
use super::cancel::ask_idle;
use super::describe::Shape;
use super::params::params_of;
use super::run::Call;
use super::tier::Tier;
use super::{PgAdapter, catalog, explain, introspect, pool_metrics, sample};

#[async_trait]
impl DbAdapter for PgAdapter {
    async fn execute(&self, query: ExecQuery<'_>) -> Result<ExecResult, ExecError> {
        self.execute_with_params(query, &[]).await
    }

    async fn execute_with_params(
        &self,
        query: ExecQuery<'_>,
        params: &[QueryParam],
    ) -> Result<ExecResult, ExecError> {
        let tier = self.tier(query.access).await?;
        let call = Call {
            query: &query,
            params: &params_of(query.sql, params),
            shape: Shape::Asked,
        };
        self.run(&tier, call).await
    }

    async fn why_slow(&self, query: &ExecQuery<'_>, params: &[QueryParam]) -> Option<String> {
        self.look_why_slow(query, params).await
    }

    async fn describe_schema(&self, query: SchemaQuery<'_>) -> Result<ExecResult, ExecError> {
        let (sql, binds) = catalog::schema_query(&query);
        self.run_read(
            &sql,
            &binds,
            query.statement_timeout_ms,
            query.row_limit,
            query.request_id,
        )
        .await
    }

    async fn sample(&self, query: SampleQuery<'_>) -> Result<ExecResult, ExecError> {
        let sql = sample::sample_sql(query.schema, query.table, query.row_limit);
        let exec = ExecQuery {
            sql: &sql,
            binds: &[],
            statement_timeout_ms: query.statement_timeout_ms,
            row_limit: query.row_limit,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: query.request_id,
        };
        // The statement is the gateway's: a position into it means nothing
        // to the caller, the near misses do.
        self.execute_with_params(exec, &[])
            .await
            .map_err(|err| map_rejection(err, |r| r.with_position(None)))
    }

    async fn explain(&self, query: ExplainQuery<'_>) -> Result<ExecResult, ExecError> {
        self.explain_with_params(query, &[]).await
    }

    async fn explain_with_params(
        &self,
        query: ExplainQuery<'_>,
        params: &[QueryParam],
    ) -> Result<ExecResult, ExecError> {
        let sql = explain::explain_sql(query.sql, query.analyze)?;
        // A write is planned under the role that would run it — `EXPLAIN`
        // checks privileges — but still in a read-only transaction.
        let tier = self.tier(query.sql.required_access()).await?;
        let exec = ExecQuery {
            sql: &sql,
            binds: &[],
            statement_timeout_ms: query.statement_timeout_ms,
            row_limit: explain::EXPLAIN_RESULT_CAP,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: query.request_id,
        };
        let call = Call {
            query: &exec,
            params: &params_of(&sql, params),
            shape: Shape::Known,
        };
        // Positions count from the caller's statement, not the wrapper.
        let prefix = sql
            .chars()
            .count()
            .saturating_sub(query.sql.as_str().chars().count());
        self.run(&tier, call)
            .await
            .map_err(|err| map_rejection(err, |r| r.behind_prefix(prefix)))
    }

    async fn table_stats(&self, query: TableStatsQuery<'_>) -> Result<ExecResult, ExecError> {
        let (sql, binds) = introspect::table_stats_query(query.schema, query.table);
        self.run_read(
            &sql,
            &binds,
            query.statement_timeout_ms,
            query.row_limit,
            query.request_id,
        )
        .await
    }

    async fn db_activity(&self, query: ActivityQuery) -> Result<ExecResult, ExecError> {
        let read = self.activity(&self.read, &query).await?;
        if self.write.is_none() {
            return Ok(read);
        }
        let write = match self.write_tier().await {
            Ok(tier) => self.activity(&tier, &query).await,
            Err(err) => Err(err),
        };
        match write {
            Ok(write) => Ok(introspect::merge_activity(read, write, query.row_limit)),
            // A write tier this replica cannot reach (its credentials do
            // not resolve or are refused, its pool is full) may still run
            // writes — another replica's, or this one's. The read listing
            // stands, marked incomplete; the failed attempt is on the log.
            Err(
                ExecError::Connection
                | ExecError::Unavailable
                | ExecError::ShareInUse { .. }
                | ExecError::PasswordUnresolved { .. },
            ) => Ok(ExecResult {
                truncated: true,
                ..read
            }),
            Err(other) => Err(other),
        }
    }

    async fn cancel_request(&self, request_id: Uuid) -> Result<bool, ExecError> {
        // Asked of the target on both tiers, whatever this process's pools
        // hold: the statement may be another replica's.
        let read = self.cancel_on(&self.read, request_id).await;
        if read.as_ref().is_ok_and(|cancelled| *cancelled) || self.write.is_none() {
            return read;
        }
        let write = match self.write_tier().await {
            Ok(tier) => self.cancel_on(&tier, request_id).await,
            Err(err) => Err(err),
        };
        match (read, write) {
            (Ok(true), _) | (_, Ok(true)) => Ok(true),
            // "Nothing was running" needs both tiers to have said so.
            (Err(err), _) | (_, Err(err)) => Err(err),
            (Ok(false), Ok(false)) => Ok(false),
        }
    }

    fn is_stale(&self) -> bool {
        self.read.is_stale()
    }
}

/// `err` with `change` applied to it when it is a rejection.
fn map_rejection(err: ExecError, change: impl FnOnce(DbRejection) -> DbRejection) -> ExecError {
    match err {
        ExecError::Rejected(rejection) => ExecError::Rejected(change(rejection)),
        other => other,
    }
}

impl PgAdapter {
    /// What `tier`'s role is running, asked of the target: each role sees its
    /// own backends, and every replica's are there, whether or not this
    /// process ever ran one. It runs on the query pool, under the caller's
    /// share, like any statement: the cancel pool stays reserved for
    /// cancels, so a burst of listings can never hold back the cancel of a
    /// write. While writes hold every query connection the listing of the
    /// write tier waits, and the read listing answers alone.
    async fn activity(&self, tier: &Tier, query: &ActivityQuery) -> Result<ExecResult, ExecError> {
        let exec = ExecQuery {
            sql: &introspect::activity_sql(tier.kind),
            binds: &[],
            statement_timeout_ms: query.statement_timeout_ms,
            row_limit: query.row_limit,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: query.request_id,
        };
        let call = Call {
            query: &exec,
            params: &[],
            shape: Shape::Known,
        };
        self.run(tier, call).await
    }

    /// Signal `request_id`'s backends of `tier`'s role.
    async fn cancel_on(&self, tier: &Tier, request_id: Uuid) -> Result<bool, ExecError> {
        // Tested first, not signalled over like a dropped call's: the answer
        // says whether anything ran, and a second signal would find nothing.
        // Acquired here, not by the statement: a login the target refuses
        // must take the connect-phase path.
        let asked = Instant::now();
        let mut conn = match ask_idle(&tier.cancel_pool, "SELECT 1").await {
            Some(answered) => {
                let kind = tier.pool_kind(&tier.cancel_pool);
                pool_metrics::record_acquire_wait(&self.db_label, kind, asked.elapsed());
                answered
            }
            None => self.acquire(tier, &tier.cancel_pool, request_id).await?,
        };
        introspect::cancel_request(&mut conn, &self.origin(tier, request_id), request_id).await
    }
}
