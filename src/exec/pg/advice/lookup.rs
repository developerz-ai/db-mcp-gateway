//! What the catalog is asked about a refused statement, and the one round
//! trip that asks it.
//!
//! Only names the caller could already read through `describe_schema` come
//! back: the lookup runs as the read role, read-only, and keeps what that
//! role holds a privilege on — the same filter `information_schema` applies.
//! It returns names, types and enum labels, never a value from a row.
//!
//! A name of the statement reaches the lookup as a string literal, and only
//! when it holds no quote, backslash or control character ([`literal`]):
//! there is then nothing in it to escape, whatever the session lexes by.

use std::time::Duration;

use futures::TryStreamExt;
use sqlx::postgres::PgRow;
use sqlx::{Either, Executor, PgConnection, Row};

use super::super::cancel::BackendTag;
use super::names::{MAX_LISTED, MAX_NEAR_MISSES};
use super::nearby::Object;
use super::scan::Name;
use super::statement::{Source, Statement};

/// Each query's budget on the target.
const LOOKUP_TIMEOUT_MS: u32 = 400;
/// All of it, connection included. Paid once, by a call that has failed
/// already, to spare the caller the next failure.
pub(super) const LOOKUP_BUDGET: Duration = Duration::from_millis(500);

/// Columns read of all tables together, a hundred of each before more of any:
/// a wide table leaves the others theirs.
pub(super) const MAX_COLUMNS: usize = 2_000;

/// A partition is reached through its table.
const RELATION: Object = Object {
    kind: "relation",
    from: "pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition \
       AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' \
       AND has_schema_privilege(n.oid, 'USAGE')",
    name: "c.relname",
    visible: "pg_table_is_visible(oid)",
    privilege: "has_any_column_privilege(oid, 'SELECT, INSERT, UPDATE, REFERENCES')",
    // One of a name in every schema there is of a kind: as many as are told.
    alike: MAX_NEAR_MISSES,
};

/// Those a statement would call, not the ones behind an operator or a type.
const FUNCTION: Object = Object {
    kind: "function",
    from: "pg_proc c JOIN pg_namespace n ON n.oid = c.pronamespace \
     WHERE c.prokind <> 'p' AND NOT (c.proargtypes::oid[] \
         && ARRAY['internal'::regtype, 'cstring'::regtype]::oid[]) \
       AND c.oid NOT IN (SELECT o.oprcode::oid FROM pg_operator o) \
       AND has_schema_privilege(n.oid, 'USAGE')",
    name: "c.proname",
    visible: "pg_function_is_visible(oid)",
    privilege: "has_function_privilege(oid, 'EXECUTE')",
    // They are told by the name alone, which all its overloads have.
    alike: 1,
};

/// One entry of the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Entry {
    /// A relation or a function named like the typed one.
    Near(Named),
    /// One of all the relations there are, or of the schema asked for: how it
    /// is spelled.
    Listed(String),
    /// A function of the very name, with its argument types:
    /// `round(numeric,integer)`.
    Signature(String),
    Column(Column),
    /// The answer to [`all_seen`].
    AllSeen,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Named {
    pub(super) schema: String,
    pub(super) name: String,
    /// As SQL would name it: qualified unless the search path finds it.
    pub(super) spelled: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Column {
    /// Index of the [`Source`] it belongs to.
    pub(super) source: usize,
    pub(super) spelled: String,
    pub(super) name: String,
    pub(super) data_type: String,
    /// An enum's labels, each quoted, in their order: one more than a list has
    /// room for at most.
    pub(super) labels: Option<Vec<String>>,
}

/// The relations named like `typed`, and those `schema` — or without one the
/// database — holds, one more than a list has room for.
pub(super) fn relations(schema: Option<&str>, typed: &str) -> Vec<String> {
    // A CTE can have the bare name of a table: who typed a schema is told one.
    let relation = Object {
        visible: schema.map_or(RELATION.visible, |_| "false"),
        ..RELATION
    };
    let Some(near) = relation.named_like(schema, typed) else {
        return Vec::new();
    };
    let within = schema.and_then(literal);
    let within = within.map(|schema| format!(" AND n.nspname = {schema}"));
    let candidates = format!(
        "SELECT c.oid, n.nspname::text AS schema, c.relname::text AS name FROM {}{} OFFSET 0",
        RELATION.from,
        within.unwrap_or_default()
    );
    let listed = Object {
        kind: "listed",
        ..relation
    };
    vec![near, listed.usable(&candidates, MAX_LISTED + 1)]
}

/// Every signature of the functions named `typed`.
pub(super) fn signatures(typed: &str) -> Option<String> {
    let name = literal(typed)?;
    Some(format!(
        "SELECT 'signature', '', oid::regprocedure::text, '', '', NULL::text \
         FROM pg_proc WHERE proname = {name} AND prokind <> 'p' \
           AND has_schema_privilege(pronamespace, 'USAGE') \
           AND has_function_privilege(oid, 'EXECUTE') \
         ORDER BY 3 LIMIT 100"
    ))
}

/// The functions named like `typed`, for when there is none of that name.
pub(super) fn functions(typed: &str) -> Option<String> {
    FUNCTION.named_like(None, typed)
}

/// The columns of `sources`. `None` when no name of them can be asked.
pub(super) fn columns(sources: &[Source]) -> Option<String> {
    let listed: Vec<String> = sources
        .iter()
        .enumerate()
        .filter_map(|(at, source)| {
            let relation = resolved(source.relation.as_ref()?)?;
            Some(format!("({at}, {relation})"))
        })
        .collect();
    (!listed.is_empty()).then(|| {
        format!(
            "SELECT 'column', s.at::text, quote_ident(a.attname), a.attname::text, \
               format_type(a.atttypid, a.atttypmod), \
               (SELECT array_agg(l.label) FROM (SELECT quote_literal(e.enumlabel) AS label \
                  FROM pg_enum e WHERE e.enumtypid IN (t.oid, t.typelem) \
                  ORDER BY e.enumsortorder LIMIT {MAX_LISTED} + 1) l) \
             FROM (VALUES {}) AS s(at, relation) \
               JOIN pg_attribute a ON a.attrelid = s.relation JOIN pg_type t ON t.oid = a.atttypid \
             WHERE a.attnum > 0 AND NOT a.attisdropped \
               AND has_column_privilege(a.attrelid, a.attnum, 'SELECT, INSERT, UPDATE, REFERENCES') \
             ORDER BY (a.attnum - 1) / 100, s.at, a.attnum LIMIT {MAX_COLUMNS}",
            listed.join(", ")
        )
    })
}

/// Whether the role may see every column `statement` can read: a row if so.
/// The server names the types of columns whoever asks, and of one that is
/// hidden from `describe_schema` that is not passed on. `None` when that cannot
/// be asked.
///
/// The type at one place can come from any other: out of a subquery or a CTE,
/// or of a cast to the row type of a table that is not read at all. So every
/// name in the statement is taken for a table's, wherever it stands; a bare one
/// for any there is of that name, when no search path tells which.
pub(super) fn all_seen(statement: &Statement) -> Option<String> {
    let names = statement.every_name()?;
    let listed: Option<Vec<String>> = names
        .into_iter()
        .map(|(of, name)| {
            let of = of.map_or(Some("NULL".to_owned()), literal)?;
            Some(format!("({of}::name, {}::name)", literal(name)?))
        })
        .collect();
    let listed = listed.filter(|listed| !listed.is_empty())?.join(", ");
    let named = if statement.names_every_column() {
        "AND a.attname IN (SELECT name FROM s)"
    } else {
        ""
    };
    Some(format!(
        "WITH s(schema, name) AS (VALUES {listed}) \
         SELECT 'seen', '', '', '', '', NULL::text WHERE NOT EXISTS (SELECT 1 \
           FROM s JOIN pg_class c ON c.relname = s.name \
             JOIN pg_namespace n ON n.oid = c.relnamespace \
             JOIN pg_attribute a ON a.attrelid = c.oid \
           WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') \
             AND (n.nspname = s.schema OR s.schema IS NULL \
               AND (pg_table_is_visible(c.oid) OR current_schemas(false) = '{{}}')) \
             AND a.attnum > 0 AND NOT a.attisdropped {named} \
             AND NOT (has_schema_privilege(n.oid, 'USAGE') AND has_column_privilege( \
               a.attrelid, a.attnum, 'SELECT, INSERT, UPDATE, REFERENCES')))"
    ))
}

/// Ask `queries` in one message, for `found`. Several statements in one simple
/// query run as one transaction of their own, which ends with it whatever
/// happens in it: nothing is left for the connection's next user.
///
/// An answer is taken once it is whole, and holds whatever becomes of the
/// next: that one may fail, or take longer than the caller waits.
///
/// Unless this role ran the statement, with its `own_path`, that one's search
/// path is not known here: with none, a name is told with its schema.
pub(super) async fn ask(
    conn: &mut PgConnection,
    tag: &BackendTag,
    own_path: bool,
    queries: &[String],
    found: &mut Vec<Entry>,
) -> Result<(), sqlx::Error> {
    let path = if own_path {
        ""
    } else {
        "SET LOCAL search_path = ''; "
    };
    let batch = format!(
        "SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = {LOOKUP_TIMEOUT_MS}; \
         SET LOCAL application_name = '{tag}'; {path}{}",
        queries.join("; ")
    );
    let mut answers = conn.fetch_many(sqlx::AssertSqlSafe(batch));
    let mut answer = Vec::new();
    while let Some(part) = answers.try_next().await? {
        match part {
            Either::Right(row) => answer.push(entry(&row)?),
            Either::Left(_whole) => found.append(&mut answer),
        }
    }
    Ok(())
}

fn entry(row: &PgRow) -> Result<Entry, sqlx::Error> {
    let text = |at: usize| row.try_get::<String, _>(at);
    Ok(match text(0)?.as_str() {
        "listed" => Entry::Listed(text(2)?),
        "signature" => Entry::Signature(text(2)?),
        "seen" => Entry::AllSeen,
        "column" => Entry::Column(Column {
            source: text(1)?.parse().unwrap_or(usize::MAX),
            spelled: text(2)?,
            name: text(3)?,
            data_type: text(4)?,
            labels: row.try_get(5)?,
        }),
        _ => Entry::Near(Named {
            schema: text(1)?,
            spelled: text(2)?,
            name: text(3)?,
        }),
    })
}

/// The `oid` of the table a statement calls `relation`. A bare name is the one
/// the search path finds or, when that is another role's and none is set, the
/// only one of the name there is: `pg_catalog` is searched without a path too.
fn resolved(relation: &[Name]) -> Option<String> {
    let tables = "pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND c.relname =";
    let usable = "has_schema_privilege(n.oid, 'USAGE')";
    match relation {
        [schema, table] => Some(format!(
            "(SELECT c.oid FROM {tables} {} AND n.nspname = {} AND {usable})",
            literal(&table.text)?,
            literal(&schema.text)?
        )),
        [table] => Some(format!(
            "coalesce(CASE WHEN current_schemas(false) <> '{{}}' \
                 THEN to_regclass(quote_ident({name}))::oid END, \
               (SELECT min(c.oid) FROM {tables} {name} HAVING count(*) = 1 AND bool_and({usable})))",
            name = literal(&table.text)?
        )),
        _ => None,
    }
}

/// `text` as an SQL string, unless it holds a character a string could end
/// or change its meaning by.
pub(in super::super) fn literal(text: &str) -> Option<String> {
    let plain = !text
        .chars()
        .any(|c| matches!(c, '\'' | '\\') || c.is_control());
    plain.then(|| format!("'{text}'"))
}

#[cfg(test)]
#[path = "lookup_tests.rs"]
mod tests;
