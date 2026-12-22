//! The adapter calls behind one `describe_schema`: the catalog read and,
//! where it helps, the list of schemas. Each is a transaction of its own, so
//! on a distant target the list costs as much again as the answer.

use crate::exec::adapter::effective_timeout_ms;
use crate::exec::{DbAdapter, ExecError, ExecResult, SchemaDetail, SchemaQuery};

#[derive(Debug)]
pub(super) struct Catalog {
    pub result: ExecResult,
    /// The schemas the read role may use, when they were looked up.
    pub schemas: Option<Vec<String>>,
    /// Milliseconds the adapter spent on all of it.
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

/// Both reads share one statement budget, the query's.
pub(super) async fn read(
    adapter: &dyn DbAdapter,
    query: SchemaQuery<'_>,
    list: ListSchemas,
) -> Result<Catalog, ExecError> {
    let schemas = SchemaQuery {
        detail: SchemaDetail::Schemas,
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
            elapsed_ms,
        });
    }
    let left_ms = remaining_budget(schemas.statement_timeout_ms, elapsed_ms)?;
    let listed = adapter
        .describe_schema(SchemaQuery {
            statement_timeout_ms: Some(left_ms),
            ..schemas
        })
        .await?;
    let names = listed
        .rows
        .iter()
        .filter_map(|row| row.first()?.as_str().map(str::to_owned))
        .collect();
    Ok(Catalog {
        result,
        schemas: Some(names),
        elapsed_ms: elapsed_ms.saturating_add(listed.elapsed_ms),
    })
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
