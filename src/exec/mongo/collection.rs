//! One collection of a `describe_schema`: its row, its indexes and its
//! sample. What the server refuses to read is marked `withheld`, never left out
//! or shown empty, and never sinks the listing.

use serde_json::{Value, json};

use super::super::adapter::ExecError;
use super::super::budget::digested;
use super::super::query::{SchemaDetail, SchemaQuery};
use super::super::rejection::{DbRejection, RejectionKind};
use super::MongoAdapter;
use super::infer::{field_list, infer_fields};
use super::missing::NAMESPACE_NOT_FOUND;
use super::rejector::is_system_collection;

/// Indexes listed per collection. Mongo allows 64; the cap only bounds a
/// pathological reply.
const MAX_INDEXES: u32 = 64;

/// Why a collection's sample or indexes are `withheld`: in the gateway's own
/// words, as everything a [`DbRejection`] says.
fn why_withheld(refused: &DbRejection) -> String {
    if refused.kind() == RejectionKind::PermissionDenied {
        return "not readable by the database role".to_owned();
    }
    format!("{} (code {})", refused.message(), refused.sqlstate())
}

impl MongoAdapter {
    /// One collection's row at `query.detail`, or `None` when `query.search`
    /// matches neither its name nor (at `full`) a sampled field, or when it
    /// was dropped since it was listed.
    pub(super) async fn describe_one(
        &self,
        name: &str,
        kind: &str,
        query: &SchemaQuery<'_>,
    ) -> Result<Option<Vec<Value>>, ExecError> {
        let term = query.search.map(str::to_lowercase);
        let named = term
            .as_deref()
            .is_none_or(|term| name.to_lowercase().contains(term));
        let mut row = vec![
            Value::from(self.database_name.as_str()),
            Value::from(name),
            Value::from(kind),
        ];
        let sample = match query.detail {
            SchemaDetail::Full if is_system_collection(name) => {
                Some(withheld_sample("system collection"))
            }
            SchemaDetail::Full => Some(self.sample(name, query).await?),
            _ => None,
        };
        let field_named = |sample: &Value| {
            let fields = sample["fields"].as_array().into_iter().flatten();
            term.as_deref().is_some_and(|term| {
                fields
                    .filter_map(|field| field["name"].as_str())
                    .any(|field| field.to_lowercase().contains(term))
            })
        };
        if !named && !sample.as_ref().is_some_and(field_named) {
            return Ok(None);
        }
        if matches!(query.detail, SchemaDetail::Columns | SchemaDetail::Full) {
            // A view has none; a time series does.
            row.push(if kind == "view" {
                Value::Array(Vec::new())
            } else {
                match self.indexes(name, query).await? {
                    Some(indexes) => indexes,
                    None => return Ok(None),
                }
            });
        }
        row.extend(sample);
        Ok(Some(row))
    }

    /// The inferred fields of `collection`'s sample. One the server refuses to
    /// read (the role may not, or it is a view whose pipeline fails) is still
    /// listed, its sample withheld: it never sinks the whole listing.
    async fn sample(&self, collection: &str, query: &SchemaQuery<'_>) -> Result<Value, ExecError> {
        match self.sampled_fields(collection, query).await {
            Err(ExecError::Rejected(refused)) => Ok(withheld_sample(&why_withheld(&refused))),
            sampled => sampled,
        }
    }

    /// The fields of up to `query.sample_limit` documents of `collection`,
    /// read as [`field_list`]s by the `find` any caller could run.
    async fn sampled_fields(
        &self,
        collection: &str,
        query: &SchemaQuery<'_>,
    ) -> Result<Value, ExecError> {
        let command = json!({ "find": collection, "filter": {} });
        let found = self
            .read_as(&command, query.sample_limit, query, field_list)
            .await?;
        // Fewer than asked for: the result budget cut them short.
        let cut = found.truncated && found.rows.len() < query.sample_limit as usize;
        Ok(digested(found.rows, |rows| {
            let lists: Vec<Value> = rows.into_iter().flatten().collect();
            infer_fields(&lists, cut)
        }))
    }

    /// `[{name, key, unique}]` for one collection; `None` when it is gone.
    /// Refused, as to a role that may not list them, they are marked
    /// `withheld` — an empty list would claim it has none.
    async fn indexes(
        &self,
        collection: &str,
        query: &SchemaQuery<'_>,
    ) -> Result<Option<Value>, ExecError> {
        let command = json!({ "listIndexes": collection });
        let listed = match self.read(&command, MAX_INDEXES, query).await {
            Err(ExecError::Rejected(refused)) if refused.sqlstate() == NAMESPACE_NOT_FOUND => {
                return Ok(None);
            }
            Err(ExecError::Rejected(refused)) => {
                return Ok(Some(json!([{ "withheld": why_withheld(&refused) }])));
            }
            listed => listed?,
        };
        let indexes = digested(listed.rows, |rows| {
            rows.iter()
                .filter_map(|row| row.first())
                .map(|index| {
                    Ok(json!({
                        "name": string_field(index, "name")?,
                        "key": index.get("key").cloned().ok_or(ExecError::Decode)?,
                        "unique": index.get("unique").and_then(Value::as_bool).unwrap_or(false),
                    }))
                })
                .collect::<Result<Vec<_>, ExecError>>()
        })?;
        Ok(Some(Value::Array(indexes)))
    }
}

/// The `sample` of a collection that is not read: a `system.*` one (server
/// state, not application data — see the rejector), or one the server refuses.
fn withheld_sample(why: &str) -> Value {
    json!({ "sampled": 0, "fields": [], "truncated": false, "withheld": why })
}

/// A string field the server always sends; its absence is a decode error,
/// never a fabricated value.
pub(super) fn string_field<'a>(document: &'a Value, field: &str) -> Result<&'a str, ExecError> {
    document
        .get(field)
        .and_then(Value::as_str)
        .ok_or(ExecError::Decode)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_fields_are_decode_errors() {
        let doc = json!({ "name": "users" });
        assert_eq!(string_field(&doc, "name").ok(), Some("users"));
        assert!(matches!(string_field(&doc, "type"), Err(ExecError::Decode)));
    }
}
