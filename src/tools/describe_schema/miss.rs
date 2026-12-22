//! What to ask for when nothing matched. An agent sends what the hint says,
//! so each one is a call that differs from the call just made and can find
//! more: a hint that leads back to the same empty answer is a loop.

use serde_json::{Value, json};

use super::{Arguments, DEFAULT_SCHEMA, Detail};

/// The default `detail` reads `information_schema`, which leaves them out.
const ALSO_MATERIALIZED: &str = "materialized views included, whose columns come with `detail`: \
                                 \"full\"";

/// The next call after an empty Postgres listing. `schemas`: those the read
/// role may use.
pub(super) fn postgres(args: &Arguments, schemas: &[String]) -> String {
    let default_detail = args.detail == Detail::Columns;
    if let Some(term) = &args.search {
        let named = args.schema.is_some() || args.table.is_some();
        if named || default_detail {
            let place = if named { " where you looked" } else { "" };
            return format!(
                "no table or column name{place} contains {}: call again with {} instead, which \
                 looks in every schema, {ALSO_MATERIALIZED}",
                json!(term),
                json!({ "search": term, "detail": "names" }),
            );
        }
        return format!(
            "no table, view or column name in any schema contains {}: call again with a shorter \
             or another `search`, or without it and with one of `schemas` as `schema`",
            json!(term)
        );
    }
    if let Some(table) = &args.table {
        if let Some((schema, bare)) = qualified(table) {
            return format!(
                "`table` is the bare name: call again with {} added",
                json!({ "schema": schema, "table": bare })
            );
        }
        return format!(
            "nothing in schema {} is named {}: call again with {} instead, which looks for it in \
             every schema, {ALSO_MATERIALIZED}",
            json!(args.schema.as_deref().unwrap_or(DEFAULT_SCHEMA)),
            json!(table),
            json!({ "search": table, "detail": "names" }),
        );
    }
    let schema = args.schema.as_deref().unwrap_or(DEFAULT_SCHEMA);
    let there = schemas.iter().any(|name| name == schema);
    if there && default_detail {
        return format!(
            "no table in schema {}: call again with {} instead, which lists everything it holds, \
             {ALSO_MATERIALIZED}",
            json!(schema),
            json!({ "schema": schema, "detail": "names" }),
        );
    }
    if schemas.iter().any(|name| name != schema) {
        return format!(
            "the read role sees nothing in schema {}: call again with another of `schemas` as \
             `schema`",
            json!(schema)
        );
    }
    "the read role sees no table in this database; the gateway operator grants it access".to_owned()
}

/// The next call after an empty Mongo listing.
pub(super) fn mongo(args: &Arguments) -> String {
    match (&args.search, &args.table) {
        (Some(term), _) => nothing_like("contains", term, &json!({ "detail": "names" })),
        (None, Some(name)) => nothing_like("is", name, &json!({ "search": name })),
        (None, None) => {
            "the read role sees no collection in this database; the gateway operator grants it \
             access"
                .to_owned()
        }
    }
}

fn nothing_like(relation: &str, name: &str, next: &Value) -> String {
    format!(
        "no collection name {relation} {}: call again with {next} instead",
        json!(name)
    )
}

/// `schema.table`, as SQL writes it and `table` does not take it.
fn qualified(table: &str) -> Option<(&str, &str)> {
    table
        .split_once('.')
        .filter(|(schema, bare)| !schema.is_empty() && !bare.is_empty())
}

#[cfg(test)]
#[path = "miss_tests.rs"]
mod tests;
