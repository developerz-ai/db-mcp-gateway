//! What to ask for when nothing matched. An agent sends what the hint says,
//! so each one is a call that differs from the call just made and can find
//! more: a hint that leads back to the same empty answer is a loop.

use serde_json::{Value, json};

use super::{Arguments, DEFAULT_SCHEMA, Detail};

/// The arguments it follows take the place of all that narrow the call.
const INSTEAD: &str = "instead (`server`, `database` and `reason` stay)";

/// The default `detail` reads `information_schema`, which leaves them out.
const ALSO_MATERIALIZED: &str = "materialized views included, whose columns come with `detail`: \
                                 \"full\"";

/// Beside tables, when the schemas that belong there could not be read.
pub(super) const SCHEMAS_UNREAD: &str = "the other schemas could not be listed this time: a \
                                         `search` looks in every one";

/// The next call after an empty Postgres listing. `schemas`: those the read
/// role may use, `None` when that could not be read.
pub(super) fn postgres(args: &Arguments, schemas: Option<&[String]>) -> String {
    let default_detail = args.detail == Detail::Columns;
    if let Some(term) = &args.search {
        let named = args.schema.is_some() || args.table.is_some();
        if named || default_detail {
            let place = if named { " where you looked" } else { "" };
            return format!(
                "no table or column name{place} contains {}: call again with {} {INSTEAD}, which \
                 looks in every schema, {ALSO_MATERIALIZED}",
                json!(term),
                json!({ "search": term, "detail": "names" }),
            );
        }
        let listed = if schemas.is_some() {
            "one of `schemas` as `schema`"
        } else {
            "a `schema`"
        };
        return format!(
            "no table, view or column name in any schema contains {}: call again with a shorter \
             or another `search`, or without it and with {listed}",
            json!(term)
        );
    }
    if let Some(table) = &args.table {
        if let Some(bare) = out_of_sql(table) {
            return format!("`table` is the bare name: call again with {bare} added");
        }
        return format!(
            "nothing in schema {} is named {}: call again with {} {INSTEAD}, which looks for it in \
             every schema, {ALSO_MATERIALIZED}",
            json!(args.schema.as_deref().unwrap_or(DEFAULT_SCHEMA)),
            json!(table),
            json!({ "search": table, "detail": "names" }),
        );
    }
    let schema = args.schema.as_deref().unwrap_or(DEFAULT_SCHEMA);
    let there = |names: &[String]| names.iter().any(|name| name == schema);
    if schemas.is_none_or(there) && default_detail {
        return format!(
            "no table in schema {}: call again with {} {INSTEAD}, which lists everything it holds, \
             {ALSO_MATERIALIZED}",
            json!(schema),
            json!({ "schema": schema, "detail": "names" }),
        );
    }
    match schemas {
        None => format!(
            "the read role sees nothing in schema {}, and the others could not be listed this \
             time: call again with a `search`, which looks in every one",
            json!(schema)
        ),
        Some(names) if names.iter().any(|name| name != schema) => format!(
            "the read role sees nothing in schema {}: call again with another of `schemas` as \
             `schema`, one not tried yet; with none left, it sees no table in this database",
            json!(schema)
        ),
        Some(_) => "the read role sees no table in this database; the gateway operator grants it \
                    access"
            .to_owned(),
    }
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
        "no collection name {relation} {}: call again with {next} {INSTEAD}",
        json!(name)
    )
}

/// The arguments for `table` written as in SQL, which it does not take: out of
/// its double quotes, the schema in front of it apart. `None` for a bare name.
fn out_of_sql(table: &str) -> Option<Value> {
    let mut parts = Vec::new();
    let mut rest = Some(table);
    while let Some(text) = rest {
        let (name, after) = first_name(text)?;
        parts.push(name);
        rest = match after {
            "" => None,
            after => Some(after.strip_prefix('.')?),
        };
    }
    if parts == [table] || parts.iter().any(String::is_empty) {
        return None;
    }
    let bare = parts.pop()?;
    Some(match parts.pop() {
        Some(schema) => json!({ "schema": schema, "table": bare }),
        None => json!({ "table": bare }),
    })
}

/// The name at the start of `text`, out of its quotes, and what follows it.
fn first_name(text: &str) -> Option<(String, &str)> {
    let Some(mut quoted) = text.strip_prefix('"') else {
        let (name, after) = text.split_at(text.find('.').unwrap_or(text.len()));
        return Some((name.to_owned(), after));
    };
    let mut name = String::new();
    loop {
        let (part, after) = quoted.split_once('"')?;
        name.push_str(part);
        // Two of them are one, inside the name.
        match after.strip_prefix('"') {
            Some(more) => {
                name.push('"');
                quoted = more;
            }
            None => return Some((name, after)),
        }
    }
}

#[cfg(test)]
#[path = "miss_tests.rs"]
mod tests;
