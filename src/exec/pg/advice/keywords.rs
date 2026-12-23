//! The keywords a refused statement is read by: those that tell where a query
//! and its tables start and end.

use super::scan::Name;

/// Bare words that cannot name the table they stand behind.
const NOT_AN_ALIAS: &[&str] = &[
    "cross",
    "except",
    "fetch",
    "for",
    "full",
    "group",
    "having",
    "inner",
    "intersect",
    "join",
    "left",
    "limit",
    "natural",
    "offset",
    "on",
    "order",
    "returning",
    "right",
    "select",
    "set",
    "tablesample",
    "union",
    "using",
    "values",
    "when",
    "where",
    "window",
    "with",
];

/// The other words told apart here.
const OPENS: &[&str] = &[
    "delete", "from", "insert", "into", "lateral", "only", "update",
];

/// Bare words after which a `FROM` list is over.
const ENDS_FROM: &[&str] = &[
    "fetch",
    "for",
    "group",
    "having",
    "limit",
    "offset",
    "order",
    "returning",
    "where",
    "window",
];

/// The first word of a query.
const STARTS_QUERY: &[&str] = &["delete", "insert", "select", "update", "values", "with"];

/// A keyword of the clauses told apart here.
pub(super) fn is_keyword(word: &str) -> bool {
    OPENS.contains(&word) || NOT_AN_ALIAS.contains(&word)
}

/// Whether `name` behind a table can be what the query calls it.
pub(super) fn is_alias(name: &Name) -> bool {
    name.quoted || !NOT_AN_ALIAS.contains(&name.text.as_str())
}

/// Whether `word` is a query's first.
pub(super) fn starts_query(word: &str) -> bool {
    STARTS_QUERY.contains(&word)
}

/// Whether a `FROM` list is over at `word`.
pub(super) fn ends_from(word: &str) -> bool {
    ENDS_FROM.contains(&word)
}
