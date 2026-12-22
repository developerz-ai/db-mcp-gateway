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
use super::statement::Source;

/// Each query's budget on the target.
const LOOKUP_TIMEOUT_MS: u32 = 400;
/// All of it, connection included. Paid once, by a call that has failed
/// already, to spare the caller the next failure.
pub(super) const LOOKUP_BUDGET: Duration = Duration::from_millis(500);

/// Relations the read role may see, as the caller would spell them:
/// qualified unless the search path already finds them. A partition is
/// reached through its table.
const RELATIONS_SQL: &str = "SELECT 'relation', n.nspname::text, \
       CASE WHEN pg_table_is_visible(c.oid) THEN quote_ident(c.relname) \
         ELSE quote_ident(n.nspname) || '.' || quote_ident(c.relname) END, \
       c.relname::text, '', NULL::text \
     FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
     WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f') AND NOT c.relispartition \
       AND n.nspname <> 'information_schema' AND n.nspname !~ '^pg_' \
       AND has_schema_privilege(n.oid, 'USAGE') \
       AND has_any_column_privilege(c.oid, 'SELECT, INSERT, UPDATE, REFERENCES') \
     ORDER BY 3 LIMIT 5000";

/// One entry of the catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Entry {
    Relation(Relation),
    Column(Column),
    /// `signature` is its name and argument types: `round(numeric,integer)`.
    Function {
        signature: String,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Relation {
    pub(super) schema: String,
    pub(super) name: String,
    /// As SQL would name it.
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

/// The relations the read role sees.
pub(super) fn relations() -> String {
    RELATIONS_SQL.to_owned()
}

/// The columns of `sources`, each resolved by the search path as the
/// statement's own names are. `None` when no name of them can be asked.
pub(super) fn columns(sources: &[Source]) -> Option<String> {
    let listed: Vec<String> = sources
        .iter()
        .enumerate()
        .filter_map(|(at, source)| Some(format!("({at}, to_regclass({}))", regclass(source)?)))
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
             ORDER BY s.at, a.attnum LIMIT 2000",
            listed.join(", ")
        )
    })
}

/// Every signature of the functions named `name`; when there is none, the
/// functions whose name is `spread` characters longer or shorter at most:
/// those a statement would call, not the ones behind an operator or a type.
pub(super) fn functions(name: &str, spread: usize) -> Option<String> {
    let typed = literal(name)?;
    Some(format!(
        "SELECT 'function', '', p.oid::regprocedure::text, p.proname::text, '', NULL::text \
         FROM pg_proc p WHERE p.prokind <> 'p' AND (p.proname = {typed} \
           OR (NOT EXISTS (SELECT FROM pg_proc e WHERE e.proname = {typed}) \
             AND length(p.proname) BETWEEN length({typed}) - {spread} \
               AND length({typed}) + {spread} \
             AND NOT (p.proargtypes::oid[] \
               && ARRAY['internal'::regtype, 'cstring'::regtype]::oid[]) \
             AND p.oid NOT IN (SELECT o.oprcode::oid FROM pg_operator o))) \
           AND has_schema_privilege(p.pronamespace, 'USAGE') \
           AND has_function_privilege(p.oid, 'EXECUTE') \
         ORDER BY 3 LIMIT 5000"
    ))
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
                "relation" => Entry::Relation(Relation {
                    schema: text(1)?,
                    spelled: text(2)?,
                    name: text(3)?,
                }),
                "function" => Entry::Function {
                    signature: text(2)?,
                    name: text(3)?,
                },
                _ => Entry::Column(Column {
                    source: text(1)?.parse().unwrap_or(usize::MAX),
                    spelled: text(2)?,
                    name: text(3)?,
                    data_type: text(4)?,
                    labels: row.try_get(5)?,
                }),
            })
        })
        .collect()
}

/// `source`'s name as the literal `to_regclass` reads it from.
fn regclass(source: &Source) -> Option<String> {
    let quoted: Vec<String> = source
        .parts
        .iter()
        .map(|part| format!("\"{}\"", part.replace('"', "\"\"")))
        .collect();
    literal(&quoted.join("."))
}

/// `text` as an SQL string, unless it holds a character a string could end
/// or change its meaning by.
fn literal(text: &str) -> Option<String> {
    let plain = !text
        .chars()
        .any(|c| matches!(c, '\'' | '\\') || c.is_control());
    plain.then(|| format!("'{text}'"))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn source(parts: &[&str]) -> Source {
        Source {
            parts: parts.iter().map(|part| (*part).to_owned()).collect(),
            alias: None,
        }
    }

    #[test]
    fn a_name_that_could_end_its_string_is_not_asked() {
        for hostile in ["x'; SELECT 1 --", "x\\", "x\n", "\0"] {
            assert_eq!(columns(&[source(&[hostile])]), None, "{hostile:?}");
            assert_eq!(functions(hostile, 1), None, "{hostile:?}");
        }
        let sql = columns(&[source(&["a'b"]), source(&["app", "My \"T\""])]).expect("one of them");
        assert!(
            sql.contains(r#"FROM (VALUES (1, to_regclass('"app"."My ""T"""')))"#),
            "{sql}"
        );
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
