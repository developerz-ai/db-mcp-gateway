//! A read of a collection that does not exist. Mongo answers one with an
//! empty result, which an agent that misspelled a name takes for "no data"
//! and reports as fact. So an empty answer is checked against the catalog
//! before it is given, and a name that is not there is refused with the
//! names close to it.
//!
//! Only names the role can already list are offered (`authorizedCollections`).
//! A check that is slow or fails leaves the empty answer as the server gave
//! it; once the name is known to be missing, the read is refused whether or
//! not the names close to it could be found.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::super::adapter::{ExecError, ExecResult, effective_timeout_ms};
use super::super::query::ExecQuery;
use super::super::rejection::{DbRejection, RejectionKind};
use super::MongoAdapter;
use super::bson_json::raw_to_json;
use super::rejector::is_system_collection;
use super::spelling::closest;

/// Mongo's `NamespaceNotFound`, which it raises itself for `listIndexes`.
pub(super) const NAMESPACE_NOT_FOUND: &str = "26";

/// Both lookups together, within what is left of the call's own budget.
const LOOKUP_BUDGET: Duration = Duration::from_secs(1);
/// Collection names read for the near misses.
const MAX_NAMES: u32 = 5_000;

impl MongoAdapter {
    /// [`Self::run`], with a read of a collection that does not exist
    /// refused instead of answered empty. A role narrowed to some
    /// collections is told `not authorized` for a misspelled one; it gets
    /// the names it does hold a privilege on.
    pub(super) async fn run_known(&self, query: &ExecQuery<'_>) -> Result<ExecResult, ExecError> {
        let started = Instant::now();
        let result = self.run(query, raw_to_json).await;
        let suspect = match &result {
            Ok(answer) => found_nothing(answer),
            Err(ExecError::Rejected(refused)) => {
                refused.sqlstate() == NAMESPACE_NOT_FOUND
                    || refused.kind() == RejectionKind::PermissionDenied
            }
            Err(_) => false,
        };
        let Some(collection) = suspect.then(|| collection_of(query.sql)).flatten() else {
            return result;
        };
        let statement =
            Duration::from_millis(effective_timeout_ms(query.statement_timeout_ms).into());
        let left = LOOKUP_BUDGET.min(statement.saturating_sub(started.elapsed()));
        let deadline = Instant::now() + left;
        // Two steps, so that the empty read of a collection that does exist —
        // by far the common one — costs one lookup by name.
        let named = json!({ "name": &collection });
        match self.names(named, query, deadline).await {
            Some(found) if found.is_empty() => {}
            Some(_) | None => return result,
        }
        // From here on it is known to be missing; what it may have meant is
        // only a help.
        let names = self.names(json!({}), query, deadline).await;
        let near = closest(
            &collection,
            names
                .iter()
                .flatten()
                .map(String::as_str)
                .filter(|name| !is_system_collection(name)),
        );
        Err(ExecError::Rejected(match result {
            Err(ExecError::Rejected(refused))
                if refused.kind() == RejectionKind::PermissionDenied =>
            {
                refused.with_near_misses(near)
            }
            _ => unknown(&collection).with_near_misses(near),
        }))
    }

    /// The names of the collections `filter` matches; `None` when `deadline`
    /// passes first or the server refuses to say.
    async fn names(
        &self,
        filter: Value,
        query: &ExecQuery<'_>,
        deadline: Instant,
    ) -> Option<Vec<String>> {
        let left = deadline.saturating_duration_since(Instant::now());
        let sql = list_command(filter).to_string();
        let listing = ExecQuery {
            sql: &sql,
            statement_timeout_ms: Some(u32::try_from(left.as_millis()).unwrap_or(u32::MAX)),
            row_limit: MAX_NAMES,
            ..*query
        };
        let Ok(Ok(listed)) = tokio::time::timeout(left, self.run(&listing, raw_to_json)).await
        else {
            tracing::debug!(request_id = %query.request_id, "collection lookup gave up");
            return None;
        };
        let names = listed.rows.iter();
        let names = names.filter_map(|row| row.first()?.get("name")?.as_str());
        Some(names.map(str::to_owned).collect())
    }
}

fn unknown(collection: &str) -> DbRejection {
    let message = format!(
        "collection `{collection}` does not exist in this database; \
         describe_schema lists the ones that do"
    );
    DbRejection::new(NAMESPACE_NOT_FOUND, &message, "")
}

/// `listCollections` as a role without that privilege may still run it: the
/// names and types of the collections it holds any privilege on. For a role
/// that has it, every collection.
pub(super) fn list_command(filter: Value) -> Value {
    json!({
        "listCollections": 1,
        "nameOnly": true,
        "authorizedCollections": true,
        "filter": filter,
    })
}

/// Whether the command found no document: no row at all, or a count of zero.
fn found_nothing(answer: &ExecResult) -> bool {
    if answer.truncated {
        return false;
    }
    match answer.rows.as_slice() {
        [] => true,
        [row] => answer.columns == ["count"] && row.first() == Some(&Value::from(0)),
        _ => false,
    }
}

/// The collection a read names, when it names one: `listCollections` and an
/// `aggregate: 1` do not.
fn collection_of(command: &str) -> Option<String> {
    let command: Value = serde_json::from_str(command).ok()?;
    let (_, target) = command.as_object()?.iter().next()?;
    target.as_str().map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(columns: &[&str], rows: Vec<Vec<Value>>) -> ExecResult {
        ExecResult {
            columns: columns.iter().map(|c| (*c).to_owned()).collect(),
            rows,
            ..ExecResult::default()
        }
    }

    #[test]
    fn an_empty_read_and_a_zero_count_found_nothing() {
        assert!(found_nothing(&answer(&["document"], vec![])));
        assert!(found_nothing(&answer(&["count"], vec![vec![json!(0)]])));
        assert!(!found_nothing(&answer(&["count"], vec![vec![json!(3)]])));
        // A document that is the number 0 is a value, not a count.
        assert!(!found_nothing(&answer(&["value"], vec![vec![json!(0)]])));
        let cut = ExecResult {
            truncated: true,
            ..answer(&["document"], vec![])
        };
        assert!(!found_nothing(&cut), "a row limit of zero proves nothing");
    }

    #[test]
    fn only_a_named_collection_can_be_unknown() {
        assert_eq!(
            collection_of(r#"{"find":"users"}"#).as_deref(),
            Some("users")
        );
        assert_eq!(collection_of(r#"{"aggregate":1,"pipeline":[]}"#), None);
        assert_eq!(collection_of(r#"{"listCollections":1}"#), None);
    }
}
