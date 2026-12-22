//! Command dispatch: run one rejector-accepted command under the gateway's
//! `maxTimeMS` budget and the kill-on-drop guard, collecting results up to
//! the row and byte budget.

use std::time::{Duration, Instant};

use mongodb::bson::{Bson, Document, RawBson, RawDocument, doc};
use mongodb::error::{Error as MongoError, ErrorKind};
use serde_json::Value;

use super::super::adapter::{
    ExecError, ExecResult, MAX_RESULT_BYTES, TOKIO_TIMEOUT_SLACK_MS, effective_timeout_ms,
};
use super::super::budget::{ResultBudget, RowWeight};
use super::super::query::ExecQuery;
use super::bson_json::{Unrendered, raw_value_to_json};
use super::cancel::{self, Reservation};
use super::{CONNECT_TIMEOUT, MongoAdapter, rejector};

/// What one document of a cursor becomes in the result, claimed as it is made.
pub(super) type Render = fn(&RawDocument, &mut RowWeight<'_>) -> Result<Value, Unrendered>;

impl MongoAdapter {
    /// `DbAdapter::execute` (see its doc for the guards), each cursor
    /// document turned into its cell by `render`.
    pub(super) async fn run(
        &self,
        query: &ExecQuery<'_>,
        render: Render,
    ) -> Result<ExecResult, ExecError> {
        let command = rejector::parse_command(query.sql)
            .map_err(|err| ExecError::Forbidden(err.to_string()))?;

        // The caller's share of the pool, then a connection of it, both
        // taken outside the time budget as the pg adapter's acquire is.
        let slot = self.callers.take(CONNECT_TIMEOUT).await?;
        let reservation = Reservation {
            _connection: self.reserve_connection().await?,
            _slot: slot,
        };
        let effective_ms = effective_timeout_ms(query.statement_timeout_ms);
        let budget = Duration::from_millis(u64::from(effective_ms) + TOKIO_TIMEOUT_SLACK_MS);
        let dispatch = self.dispatch(command, query, effective_ms, render, reservation);
        match tokio::time::timeout(budget, dispatch).await {
            Ok(result) => result,
            Err(_elapsed) => Err(ExecError::Timeout),
        }
    }

    /// Stamp the DB-side budget on one already-accepted command and run it.
    /// `reservation` is held until the command is done, its cancel included.
    /// Split out of [`Self::run`] so the `tokio::time::timeout` there covers the cursor drain as well as the initial dispatch.
    async fn dispatch(
        &self,
        mut cmd: Document,
        query: &ExecQuery<'_>,
        effective_ms: u32,
        render: Render,
        reservation: Reservation,
    ) -> Result<ExecResult, ExecError> {
        let command_name = first_command_name(&cmd).ok_or(ExecError::Sql)?;

        // Unconditional: `insert` overwrites, so a caller-supplied
        // `maxTimeMS` in the raw command can only ever be replaced by the
        // gateway's clamped value — it can't be used to buy more budget.
        cmd.insert("maxTimeMS", i64::from(effective_ms));
        cap_server_side(&mut cmd, &command_name, query.row_limit);
        // Marker for the cancel guard's `currentOp` lookup — see
        // `cancel::stamp_marker` and `DbAdapter::execute`'s doc comment.
        let marker = cancel::stamp_marker(&mut cmd);
        let mut kill_guard = cancel::KillOpOnDrop::armed(
            self.client.clone(),
            marker,
            self.detached.clone(),
            reservation,
        );

        let started = Instant::now();
        // Wrapped in a block so `?` inside it is captured into `result`
        // rather than skipping `kill_guard.disarm()` below — same posture as
        // `pg::run_query`'s `CancelOnDrop`.
        let result = async {
            let (column, collected) = match command_name.as_str() {
                "find" | "aggregate" | "listCollections" | "listIndexes" => {
                    ("document", self.drain_cursor(cmd, query, render).await?)
                }
                "count" => ("count", self.count(cmd, query).await?),
                "distinct" => ("value", self.distinct(cmd, query).await?),
                // Rejector already filters to the commands above.
                // This arm exists for type-system completeness — if the
                // rejector's allow-list and dispatch table drift, fail loudly.
                other => {
                    return Err(ExecError::Forbidden(format!(
                        "command `{other}` is rejector-allowed but not dispatch-wired"
                    )));
                }
            };
            Ok(ExecResult {
                columns: vec![column.to_string()],
                column_types: Vec::new(),
                rows: collected.rows,
                truncated: collected.truncated,
                elapsed_ms: started.elapsed().as_millis() as u64,
                rows_affected: None,
            })
        }
        .await;
        // Command finished (success or typed error) — no orphaned operation
        // to kill. Guard stays armed ONLY if this future is dropped while
        // awaiting above (agent disconnect / outer `tokio::time::timeout`).
        kill_guard.disarm();
        result
    }

    /// Cursor-returning commands: the initial response *and* follow-up
    /// `getMore` calls, until the budget runs out.
    async fn drain_cursor(
        &self,
        cmd: Document,
        query: &ExecQuery<'_>,
        render: Render,
    ) -> Result<Rows, ExecError> {
        let db = self.client.database(&self.database_name);
        let mut sent = db.run_cursor_command(cmd.clone()).await;
        if sent.as_ref().is_err_and(connection_lost) {
            sent = db.run_cursor_command(cmd).await;
        }
        let mut cursor = sent.map_err(|e| self.classify(e, query.sql))?;
        let mut budget = ResultBudget::new(query.row_limit);
        // The documents are held to the byte cap too: a rendered row may
        // weigh far less than the document it was read from.
        let mut wire_left = MAX_RESULT_BYTES;
        let mut truncated = false;
        while cursor
            .advance()
            .await
            .map_err(|e| self.classify(e, query.sql))?
        {
            let document = cursor.current();
            truncated = match wire_left.checked_sub(document.as_bytes().len()) {
                Some(left) if budget.has_row_left() => {
                    wire_left = left;
                    !keep(&mut budget, |weight| render(document, weight))?
                }
                _ => true,
            };
            if truncated {
                break;
            }
        }
        Ok(Rows {
            rows: budget.into_rows(),
            truncated,
        })
    }

    /// The reply of a command that answers in one document.
    async fn reply(&self, cmd: Document, query: &ExecQuery<'_>) -> Result<Document, ExecError> {
        let db = self.client.database(&self.database_name);
        let mut sent = db.run_command(cmd.clone()).await;
        if sent.as_ref().is_err_and(connection_lost) {
            sent = db.run_command(cmd).await;
        }
        sent.map_err(|e| self.classify(e, query.sql))
    }

    /// `count` answers in one field, `n`. A reply without it is a decode
    /// error, never a `null` count.
    async fn count(&self, cmd: Document, query: &ExecQuery<'_>) -> Result<Rows, ExecError> {
        let response = self.reply(cmd, query).await?;
        let n = response
            .get_i64("n")
            .or_else(|_| response.get_i32("n").map(i64::from))
            .map_err(|_| ExecError::Decode)?;
        // The result shape is fixed at one row, so the row cap (which may be
        // 0 for an internal caller) has to be applied explicitly.
        let mut budget = ResultBudget::new(query.row_limit);
        let truncated = !budget.push(vec![Value::from(n)]);
        Ok(Rows {
            rows: budget.into_rows(),
            truncated,
        })
    }

    async fn distinct(&self, cmd: Document, query: &ExecQuery<'_>) -> Result<Rows, ExecError> {
        distinct_rows(self.reply(cmd, query).await?, query.row_limit)
    }
}

/// `distinct` answers with every value in one array; the budget applies to it
/// value by value. The driver has decoded the reply (it gives the bytes of one
/// to a cursor only), so it is used up here and not written out again whole.
fn distinct_rows(mut reply: Document, row_limit: u32) -> Result<Rows, ExecError> {
    let Some(Bson::Array(values)) = reply.remove("values") else {
        return Err(ExecError::Decode);
    };
    let mut budget = ResultBudget::new(row_limit);
    let mut truncated = false;
    for value in values {
        truncated = !budget.has_row_left() || {
            let value = RawBson::try_from(value).map_err(|_| ExecError::Decode)?;
            let value = value.as_raw_bson_ref();
            !keep(&mut budget, |weight| raw_value_to_json(value, weight))?
        };
        if truncated {
            break;
        }
    }
    Ok(Rows {
        rows: budget.into_rows(),
        truncated,
    })
}

/// Whether the pooled connection was gone — closed by the server or something
/// between while it sat idle, which only using it finds out. The driver does
/// not run a raw command again; every one the rejector admits is a read, so
/// the gateway does, once, on a fresh connection and the same budget.
fn connection_lost(err: &MongoError) -> bool {
    matches!(
        err.kind.as_ref(),
        ErrorKind::Io(_) | ErrorKind::ConnectionPoolCleared { .. }
    )
}

/// Keep what `render` makes as a row; `false` when `budget` has no room for it.
fn keep(
    budget: &mut ResultBudget,
    render: impl FnOnce(&mut RowWeight<'_>) -> Result<Value, Unrendered>,
) -> Result<bool, ExecError> {
    let rendered = render(&mut RowWeight::new(budget));
    match rendered {
        Ok(cell) => Ok(budget.push(vec![cell])),
        Err(Unrendered::TooLarge) => {
            budget.stop();
            Ok(false)
        }
        Err(Unrendered::Failed(err)) => Err(err),
    }
}

/// Collected rows and whether the budget cut them short.
struct Rows {
    rows: Vec<Vec<Value>>,
    truncated: bool,
}

/// Push the row cap to the server so it stops producing what the gateway
/// would discard: `row_limit + 1` documents (one past the cap, so
/// `truncated` can still be detected). A caller's own smaller `find` limit
/// is kept. `count` and `distinct` answer in one reply and need nothing.
///
/// An aggregation's batch is one larger than its `$limit`: a batch the limit
/// fills exactly leaves the cursor open on the server, for the driver to
/// close with a `killCursors` that no permit reserves a connection for.
fn cap_server_side(cmd: &mut Document, command: &str, row_limit: u32) {
    let cap = i64::from(row_limit) + 1;
    match command {
        "find" => {
            let limit = match cmd.get("limit") {
                Some(Bson::Int32(n)) if *n > 0 => i64::from(*n).min(cap),
                Some(Bson::Int64(n)) if *n > 0 => (*n).min(cap),
                // `5.0`: the server reads a whole double as that integer.
                Some(Bson::Double(n)) if *n >= 1.0 => (*n as i64).min(cap),
                _ => cap,
            };
            cmd.insert("limit", limit);
            cmd.insert("batchSize", limit);
        }
        "aggregate" => {
            if let Ok(pipeline) = cmd.get_array_mut("pipeline") {
                pipeline.push(Bson::Document(doc! { "$limit": cap }));
            }
            cmd.insert("cursor", doc! { "batchSize": cap + 1 });
        }
        _ => {}
    }
}

/// Pluck the wire-order first key (the command name) out of an already-
/// parsed `Document`. Mongo's wire convention is "first key is the
/// command name" — bson 3's `Document` preserves insertion order so
/// `keys().next()` returns it.
fn first_command_name(doc: &Document) -> Option<String> {
    doc.keys().next().map(|k| k.to_string())
}

#[cfg(test)]
#[path = "dispatch_tests.rs"]
mod tests;
