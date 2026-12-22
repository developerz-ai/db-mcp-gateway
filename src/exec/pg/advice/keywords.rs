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
    "conflict", "delete", "from", "insert", "into", "lateral", "only", "update",
];

/// Bare words after which a `FROM` list is over.
const ENDS_FROM: &[&str] = &[
    "except",
    "fetch",
    "for",
    "group",
    "having",
    "intersect",
    "limit",
    "offset",
    "order",
    "returning",
    "set",
    "union",
    "when",
    "where",
    "window",
];

/// A keyword of the clauses told apart here.
pub(super) fn is_keyword(word: &str) -> bool {
    OPENS.contains(&word) || NOT_AN_ALIAS.contains(&word)
}

/// Whether `name` behind a table can be what the query calls it.
pub(super) fn is_alias(name: &Name) -> bool {
    name.quoted || !NOT_AN_ALIAS.contains(&name.text.as_str())
}

/// Whether a `FROM` list is over at `word`.
pub(super) fn ends_from(word: &str) -> bool {
    ENDS_FROM.contains(&word)
}
