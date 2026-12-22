//! The adapter calls behind one `describe_schema`: the catalog read and,
//! where it helps, the list of schemas. Each is a transaction of its own, so
//! on a distant target the list costs as much again as the answer.

use std::time::Instant;

use uuid::Uuid;

use crate::exec::adapter::effective_timeout_ms;
use crate::exec::{DbAdapter, ExecError, ExecResult, SchemaDetail, SchemaQuery};

use super::MAX_CATALOG_ROWS;

#[derive(Debug)]
pub(super) struct Catalog {
    pub result: ExecResult,
    /// The schemas the read role may use; `None` when they were not wanted,
    /// or could not be read whole.
    pub schemas: Option<Vec<String>>,
    /// Whether schema names were read, whole or not.
    pub schemas_read: bool,
    /// Milliseconds all of it took.
    pub elapsed_ms: u64,
}

/// Whether the call wants the schemas beside its listing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ListSchemas {
    /// The call narrowed nothing: where else to look is half the answer.
    Always,
    /// It named what it is after. Only a miss leaves it wondering which
    /// schema to try.
    OnMiss,
    /// The engine has none.
    Never,
}

/// Both reads share one statement budget, the query's. The tables are the
/// answer: once they are read, no failure of the second read takes them away.
/// A cancellation does, for it is of the call.
pub(super) async fn read(
    adapter: &dyn DbAdapter,
    query: SchemaQuery<'_>,
    list: ListSchemas,
) -> Result<Catalog, ExecError> {
    let schemas = SchemaQuery {
        detail: SchemaDetail::Schemas,
        // Not the listing's, which at `full` is for far heavier rows.
        row_limit: MAX_CATALOG_ROWS,
        ..query
    };
    let result = adapter.describe_schema(query).await?;
    let elapsed_ms = result.elapsed_ms;
    let wanted = match list {
        ListSchemas::Always => true,
        ListSchemas::OnMiss => result.rows.is_empty(),
        ListSchemas::Never => false,
    };
    if !wanted {
        return Ok(Catalog {
            result,
            schemas: None,
            schemas_read: false,
            elapsed_ms,
        });
    }
    let (started, request_id) = (Instant::now(), schemas.request_id);
    let listed = match remaining_budget(schemas.statement_timeout_ms, elapsed_ms) {
        Ok(left_ms) => {
            let schemas = SchemaQuery {
                statement_timeout_ms: Some(left_ms),
                ..schemas
            };
            adapter.describe_schema(schemas).await
        }
        Err(spent) => Err(spent),
    };
    let took_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(Catalog {
        result,
        schemas_read: listed.is_ok(),
        schemas: names_in(listed, request_id)?,
        elapsed_ms: elapsed_ms.saturating_add(took_ms),
    })
}

/// The schemas in `listed`; `None` where they could not all be read, unless
/// because the call was cancelled.
fn names_in(
    listed: Result<ExecResult, ExecError>,
    request_id: Uuid,
) -> Result<Option<Vec<String>>, ExecError> {
    match listed {
        // Some of them would read as all there are.
        Ok(listed) if listed.truncated => Ok(None),
        Ok(listed) => {
            let names = listed.rows.iter();
            let names = names.filter_map(|row| row.first()?.as_str().map(str::to_owned));
            Ok(Some(names.collect()))
        }
        Err(ExecError::Cancelled) => Err(ExecError::Cancelled),
        Err(err) => {
            tracing::warn!(%request_id, %err, "schemas not read; the listing goes without them");
            Ok(None)
        }
    }
}

/// What is left of the statement budget (`grant`, clamped as the adapter
/// clamps it) after `spent_ms`; none left is a timeout.
fn remaining_budget(grant: Option<u32>, spent_ms: u64) -> Result<u32, ExecError> {
    let budget = effective_timeout_ms(grant);
    let spent = u32::try_from(spent_ms).unwrap_or(u32::MAX);
    match budget.saturating_sub(spent) {
        0 => Err(ExecError::Timeout),
        left => Ok(left),
    }
}

#[cfg(test)]
#[path = "budget_tests.rs"]
mod tests;
