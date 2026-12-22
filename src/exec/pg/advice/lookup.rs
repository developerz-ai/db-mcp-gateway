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

use sqlx::{Executor, PgConnection, Row};

use super::super::cancel::BackendTag;
use super::names::MAX_LISTED;
use super::nearby::Object;
use super::scan::Name;
use super::statement::Source;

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
    /// An enum's labels, each quoted, in their order.
    pub(super) labels: Option<String>,
}

/// The relations named like `typed`, and those `schema` — or without one the
/// database — holds, one more than a list has room for.
pub(super) fn relations(schema: Option<&str>, typed: &str) -> Vec<String> {
    let Some(near) = RELATION.named_like(schema, typed) else {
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
        ..RELATION
    };
    vec![near, listed.usable(&candidates, MAX_LISTED + 1)]
}

/// Every signature of the functions named `typed`, and the functions named
/// like it, for when the role may call none of the former.
pub(super) fn functions(typed: &str) -> Vec<String> {
    let Some(name) = literal(typed) else {
        return Vec::new();
    };
    let signatures = format!(
        "SELECT 'signature', '', oid::regprocedure::text, '', '', NULL::text \
         FROM pg_proc WHERE proname = {name} AND prokind <> 'p' \
           AND has_schema_privilege(pronamespace, 'USAGE') \
           AND has_function_privilege(oid, 'EXECUTE') \
         ORDER BY 3 LIMIT 100"
    );
    let near = FUNCTION.named_like(None, typed);
    [signatures].into_iter().chain(near).collect()
}

/// The columns of `sources`, each resolved by the search path as the
/// statement's own names are. `None` when no name of them can be asked.
pub(super) fn columns(sources: &[Source]) -> Option<String> {
    let listed: Vec<String> = sources
        .iter()
        .enumerate()
        .filter_map(|(at, source)| {
            let relation = regclass(source.relation.as_ref()?)?;
            Some(format!("({at}, to_regclass({relation}))"))
        })
        .collect();
    (!listed.is_empty()).then(|| {
        format!(
            "SELECT 'column', s.at::text, quote_ident(a.attname), a.attname::text, \
               format_type(a.atttypid, a.atttypmod), \
               (SELECT string_agg(l.label, ', ') FROM (SELECT quote_literal(e.enumlabel) AS label \
                  FROM pg_enum e WHERE e.enumtypid IN (t.oid, t.typelem) \
                  ORDER BY e.enumsortorder LIMIT 50) l) \
             FROM (VALUES {}) AS s(at, relation) \
               JOIN pg_attribute a ON a.attrelid = s.relation JOIN pg_type t ON t.oid = a.atttypid \
             WHERE a.attnum > 0 AND NOT a.attisdropped \
               AND has_column_privilege(a.attrelid, a.attnum, 'SELECT, INSERT, UPDATE, REFERENCES') \
             ORDER BY (a.attnum - 1) / 100, s.at, a.attnum LIMIT {MAX_COLUMNS}",
            listed.join(", ")
        )
    })
}

/// Ask `queries` in one message. Several statements in one simple query run
/// as one transaction of their own, which ends with it whatever happens in
/// it: nothing is left for the connection's next user.
pub(super) async fn ask(
    conn: &mut PgConnection,
    tag: &BackendTag,
    queries: &[String],
) -> Result<Vec<Entry>, sqlx::Error> {
    let batch = format!(
        "SET TRANSACTION READ ONLY; SET LOCAL statement_timeout = {LOOKUP_TIMEOUT_MS}; \
         SET LOCAL application_name = '{tag}'; {}",
        queries.join("; ")
    );
    let rows = conn.fetch_all(sqlx::AssertSqlSafe(batch)).await?;
    rows.iter()
        .map(|row| {
            let text = |at: usize| row.try_get::<String, _>(at);
            Ok(match text(0)?.as_str() {
                "listed" => Entry::Listed(text(2)?),
                "signature" => Entry::Signature(text(2)?),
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
        })
        .collect()
}

/// `relation` as the literal `to_regclass` reads it from.
fn regclass(relation: &[Name]) -> Option<String> {
    let quoted: Vec<String> = relation
        .iter()
        .map(|part| format!("\"{}\"", part.text.replace('"', "\"\"")))
        .collect();
    literal(&quoted.join("."))
}

/// `text` as an SQL string, unless it holds a character a string could end
/// or change its meaning by.
pub(super) fn literal(text: &str) -> Option<String> {
    let plain = !text
        .chars()
        .any(|c| matches!(c, '\'' | '\\') || c.is_control());
    plain.then(|| format!("'{text}'"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::super::scan::tokens;
    use super::*;

    /// The table `name`, as a statement writes it.
    fn source(name: &str) -> Source {
        let names: Vec<Name> = tokens(name)
            .iter()
            .filter_map(|token| token.name().cloned())
            .collect();
        Source {
            called: names[0].clone(),
            relation: Some(names),
            outer: false,
        }
    }

    #[test]
    fn a_name_that_could_end_its_string_is_not_asked() {
        for hostile in ["x'; SELECT 1 --", "x\\", "x\n", "\0"] {
            assert_eq!(columns(&[source(&format!("\"{hostile}\""))]), None);
            assert!(functions(hostile).is_empty(), "{hostile:?}");
            assert!(relations(None, hostile).is_empty(), "{hostile:?}");
            assert!(relations(Some(hostile), "x").is_empty(), "{hostile:?}");
        }
        let sources = [source(r#""a'b""#), source(r#"app."My ""T""""#)];
        let sql = columns(&sources).expect("one of them");
        assert!(
            sql.contains(r#"FROM (VALUES (1, to_regclass('"app"."My ""T"""')))"#),
            "{sql}"
        );
    }

    /// Its columns are in no catalog, and a table can have its name.
    #[test]
    fn a_source_that_is_no_table_is_not_asked() {
        let derived = Source {
            relation: None,
            ..source("orders")
        };
        assert_eq!(columns(&[derived]), None);
    }

    proptest! {
        /// Whatever stands between the quotes of a literal, it holds neither
        /// a quote nor a backslash.
        #[test]
        fn a_literal_is_one_string(name in "\\PC{0,20}|['\\\\\"a-z]{0,8}") {
            if let Some(sql) = literal(&name) {
                let inner = &sql[1..sql.len() - 1];
                prop_assert!(!inner.contains(['\'', '\\']), "{}", sql);
            }
        }
    }
}
