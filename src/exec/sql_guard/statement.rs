//! The word a statement opens with, and what to do in place of a statement
//! the gateway does not run.

use sqlparser::keywords::ALL_KEYWORDS;

use super::pg_scan::{Kind, Lexeme};

const UNKNOWN: &str = "unknown";

/// `(words, why a statement opening with one is refused and what to do instead)`.
const REFUSED: &[(&[&str], &str)] = &[
    (
        &["INSERT", "UPDATE", "DELETE"],
        "this call may only read; a data write needs a query_write grant on this database",
    ),
    (
        &["EXPLAIN"],
        "it takes a SELECT or, under a write grant, a data write; describe_schema lists a \
         table's columns",
    ),
    (
        &["SHOW"],
        "it takes one setting, as in SHOW server_version; describe_schema lists tables and \
         columns, list_databases the databases",
    ),
    (
        &["MERGE"],
        "write it as INSERT ... ON CONFLICT, UPDATE or DELETE, which a query_write grant covers",
    ),
    (
        &[
            "CREATE", "ALTER", "DROP", "TRUNCATE", "COMMENT", "GRANT", "REVOKE", "REASSIGN",
            "REFRESH", "SECURITY", "IMPORT", "LOAD",
        ],
        "the gateway changes no schema, privilege or extension, whatever the grant",
    ),
    (
        &[
            "BEGIN",
            "START",
            "COMMIT",
            "END",
            "ROLLBACK",
            "ABORT",
            "SAVEPOINT",
            "RELEASE",
        ],
        "every call already runs in its own transaction; send the statement alone",
    ),
    (
        &["SET", "RESET", "DISCARD"],
        "settings cannot be changed; the statement timeout comes from the grant, and SHOW reads \
         a setting",
    ),
    (
        &["DESCRIBE", "DESC"],
        "it is not Postgres SQL; describe_schema lists tables and columns",
    ),
    (
        &["USE"],
        "name the database in the tool's `database` argument",
    ),
    (&["TABLE"], "write it as SELECT * FROM the table"),
    (&["COPY"], "read the rows with SELECT"),
    (
        &["PREPARE", "EXECUTE", "DEALLOCATE"],
        "send the statement itself, its values in `params`",
    ),
    (
        &["DECLARE", "FETCH", "MOVE", "CLOSE"],
        "send the cursor's SELECT itself and page with ORDER BY and LIMIT",
    ),
    (
        &["CALL", "DO"],
        "the gateway runs no procedure or code block; send plain SQL",
    ),
    (
        &["LISTEN", "UNLISTEN", "NOTIFY"],
        "it reaches other sessions",
    ),
    (
        &["LOCK"],
        "it blocks other sessions; a SELECT needs no lock",
    ),
    (
        &[
            "VACUUM",
            "ANALYZE",
            "ANALYSE",
            "REINDEX",
            "CLUSTER",
            "CHECKPOINT",
        ],
        "maintenance is the operator's; the explain tool shows a statement's plan",
    ),
];

/// Of [`REFUSED`], those some call may run: a parse error in one is the
/// caller's to fix.
const SOMETIMES_RUN: &[&str] = &["INSERT", "UPDATE", "DELETE", "EXPLAIN", "SHOW"];

/// The word the statement in `lexemes` opens with, or the one an `EXPLAIN`
/// wraps. Never the caller's own spelling: an entry of this file or of
/// sqlparser's keyword table, or [`UNKNOWN`].
pub(super) fn opening(sql: &str, lexemes: &[Lexeme]) -> &'static str {
    let mut words = lexemes
        .iter()
        .filter(|lexeme| lexeme.kind == Kind::Word)
        .map(|lexeme| &sql[lexeme.start..lexeme.end]);
    let first = words.next().unwrap_or_default();
    match refused(first) {
        Some(("EXPLAIN", _)) => words.find_map(wrapped_by_explain).unwrap_or("EXPLAIN"),
        Some((word, _)) => word,
        None => keyword(first).unwrap_or(UNKNOWN),
    }
}

/// `text` if it opens a statement; the words of `EXPLAIN`'s options do not.
fn wrapped_by_explain(text: &str) -> Option<&'static str> {
    const QUERIES: [&str; 3] = ["SELECT", "WITH", "VALUES"];
    match refused(text) {
        Some(("ANALYZE" | "ANALYSE", _)) => None,
        Some((word, _)) => Some(word),
        None => QUERIES.into_iter().find(|q| q.eq_ignore_ascii_case(text)),
    }
}

/// `text` as sqlparser's keyword table spells it.
pub(super) fn keyword(text: &str) -> Option<&'static str> {
    let upper = text.to_ascii_uppercase();
    let at = ALL_KEYWORDS.binary_search(&upper.as_str()).ok()?;
    ALL_KEYWORDS.get(at).copied()
}

/// Whether no grant lets a statement opening with `word` run.
pub(super) fn never_runs(word: &str) -> bool {
    refused(word).is_some() && !SOMETIMES_RUN.contains(&word)
}

/// Why a statement opening with `word` is refused, and what to do instead.
pub(super) fn instead(word: &str) -> &'static str {
    refused(word).map_or(
        "the gateway runs one SELECT, EXPLAIN or SHOW or, under a write grant, one INSERT, \
         UPDATE or DELETE",
        |(_, instead)| instead,
    )
}

fn refused(text: &str) -> Option<(&'static str, &'static str)> {
    REFUSED.iter().find_map(|(words, instead)| {
        let word = words.iter().find(|word| word.eq_ignore_ascii_case(text))?;
        Some((*word, *instead))
    })
}
