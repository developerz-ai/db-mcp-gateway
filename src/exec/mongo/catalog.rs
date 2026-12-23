//! `describe_schema` and `sample` for Mongo, built from read commands that
//! go through [`MongoAdapter::execute`] like any caller's — the rejector,
//! the `maxTimeMS` budget and the kill-on-drop guard all apply.

use std::time::{Duration, Instant};

use futures::{StreamExt, stream};
use serde_json::{Value, json};

use super::super::Identifier;
use super::super::adapter::{
    DbAdapter, ExecError, ExecResult, TOKIO_TIMEOUT_SLACK_MS, effective_timeout_ms,
};
use super::super::budget::{ResultBudget, digested};
use super::super::query::{ExecQuery, SampleQuery, SchemaDetail, SchemaQuery};
use super::super::sql_guard::Access;
use super::MongoAdapter;
use super::bson_json::raw_to_json;
use super::collection::string_field;
use super::dispatch::Render;
use super::missing::list_command;

impl MongoAdapter {
    /// One row per collection: `[database, collection, type]`, plus
    /// `indexes` at `columns` and `full`, plus `sample` (see
    /// [`super::infer`]) at `full`. The whole listing — one
    /// `listCollections`, then per collection one `listIndexes` and the
    /// sample's `find`, [`MongoAdapter::fan_out`] collections at a time —
    /// shares a single time budget.
    pub(super) async fn describe(&self, query: SchemaQuery<'_>) -> Result<ExecResult, ExecError> {
        let effective_ms = effective_timeout_ms(query.statement_timeout_ms);
        let budget = Duration::from_millis(u64::from(effective_ms) + TOKIO_TIMEOUT_SLACK_MS);
        match tokio::time::timeout(budget, self.describe_within(&query)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(ExecError::Timeout),
        }
    }

    async fn describe_within(&self, query: &SchemaQuery<'_>) -> Result<ExecResult, ExecError> {
        let started = Instant::now();
        let filter = match query.table {
            Some(name) => json!({ "name": name }),
            None => json!({}),
        };
        let listed = self
            .read(&list_command(filter), query.row_limit, query)
            .await?;
        let collections = digested(listed.rows, |rows| {
            rows.iter()
                .filter_map(|row| row.first())
                .map(|found| {
                    let field = |name| string_field(found, name).map(str::to_owned);
                    Ok((field("name")?, field("type")?))
                })
                .collect::<Result<Vec<_>, ExecError>>()
        })?;

        // Each command is capped on its own; the assembled rows share one
        // budget too, so many wide collections cannot outgrow a response.
        let mut budget = ResultBudget::new(query.row_limit);
        let mut truncated = listed.truncated;
        // In order, so a listing the budget cuts is cut at the same place.
        let mut described = stream::iter(collections)
            .map(|(name, kind): (String, String)| async move {
                self.describe_one(&name, &kind, query).await
            })
            .buffered(self.fan_out);
        while let Some(row) = described.next().await {
            let Some(row) = row? else {
                continue;
            };
            if !budget.push(row) {
                truncated = true;
                break;
            }
        }
        let mut rows = budget.into_rows();
        rows.sort_by(|a, b| a[1].as_str().cmp(&b[1].as_str()));
        let mut columns = vec!["database", "collection", "type"];
        match query.detail {
            SchemaDetail::Schemas | SchemaDetail::Names => {}
            SchemaDetail::Columns => columns.push("indexes"),
            SchemaDetail::Full => columns.extend(["indexes", "sample"]),
        }
        Ok(ExecResult {
            columns: columns.into_iter().map(String::from).collect(),
            column_types: Vec::new(),
            rows,
            truncated,
            elapsed_ms: started.elapsed().as_millis() as u64,
            rows_affected: None,
        })
    }

    /// The first `row_limit` documents of the collection named `table`.
    pub(super) async fn sample_collection(
        &self,
        query: SampleQuery<'_>,
    ) -> Result<ExecResult, ExecError> {
        let command = sample_command(query.table);
        self.execute(ExecQuery {
            sql: &command,
            binds: &[],
            statement_timeout_ms: query.statement_timeout_ms,
            row_limit: query.row_limit,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: query.request_id,
        })
        .await
    }

    /// One catalog command under the schema query's budget and request id.
    pub(super) async fn read(
        &self,
        command: &Value,
        row_limit: u32,
        query: &SchemaQuery<'_>,
    ) -> Result<ExecResult, ExecError> {
        self.read_as(command, row_limit, query, raw_to_json).await
    }

    /// [`Self::read`], each document turned into its cell by `render`.
    pub(super) async fn read_as(
        &self,
        command: &Value,
        row_limit: u32,
        query: &SchemaQuery<'_>,
        render: Render,
    ) -> Result<ExecResult, ExecError> {
        let command = command.to_string();
        let query = ExecQuery {
            sql: &command,
            binds: &[],
            statement_timeout_ms: query.statement_timeout_ms,
            row_limit,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: query.request_id,
        };
        self.run(&query, render).await
    }
}

/// The `find` a sample runs. `sample_table` stores it as the audit row's
/// `sql`, so the record names exactly the command that read the collection.
pub fn sample_command(collection: Identifier<'_>) -> String {
    json!({ "find": collection.as_str(), "filter": {} }).to_string()
}
