//! Why a mongo command was refused, worded for the agent that sent it: what
//! is wrong and what to send instead. Never one of the command's *values* —
//! those stay in the original command, for the audit row.

use super::{ALLOWED_COMMANDS, allowed_fields};

/// Longest key echoed back; the rest is cut.
const MAX_ECHOED_CHARS: usize = 64;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RejectReason {
    /// Where serde_json stopped reading: 1-based line and column. Its
    /// message is not kept — it can quote the payload.
    #[error(
        "mongo command is not valid JSON at line {line}, column {column}; send one command \
         document, e.g. {{\"find\":\"users\",\"filter\":{{\"active\":true}},\"limit\":10}}"
    )]
    Malformed { line: usize, column: usize },

    /// Valid JSON holding something BSON has no value for: a malformed
    /// Extended JSON wrapper, an integer past 64 bits.
    #[error(
        "mongo command holds a value that is not Extended JSON at line {line}, column {column}; \
         write an ObjectId as {{\"$oid\":\"<24 hex digits>\"}}, a date as \
         {{\"$date\":\"2026-01-31T00:00:00Z\"}}, a long as {{\"$numberLong\":\"42\"}}"
    )]
    NotExtendedJson { line: usize, column: usize },

    #[error(
        "mongo command must be a JSON object whose first key names the command, \
         e.g. {{\"find\":\"users\",\"filter\":{{}}}}"
    )]
    EmptyCommand,

    #[error("mongo command `{0}` takes its collection name as a string: {{\"{0}\":\"users\"}}")]
    CollectionName(&'static str),

    #[error(
        "mongo command `{}` is not in the read-only allow set; {}",
        echoed(.0),
        instead_of(.0)
    )]
    DisallowedCommand(String),

    #[error("mongo command uses disallowed operator `{0}`; {instead}", instead = without(.0))]
    DisallowedOperator(&'static str),

    #[error("mongo command uses a server-internal operator (`$_…`), which is never offered")]
    InternalOperator,

    #[error("mongo stage `{stage}` is not offered: {why}")]
    RefusedStage {
        stage: &'static str,
        why: &'static str,
    },

    #[error(
        "mongo command `{command}` does not allow top-level field `{}`; it takes {}",
        echoed(.field),
        allowed_fields(.command).join(", ")
    )]
    DisallowedField { command: String, field: String },

    #[error("mongo command `{0}` may not read a `system.*` collection")]
    SystemCollection(String),

    #[error("mongo stage `{0}` must name a collection of this database")]
    ForeignNamespace(&'static str),
}

impl RejectReason {
    /// The payload is not a well-formed command (as opposed to a command
    /// refused by policy): the caller's argument error.
    pub fn is_malformed(&self) -> bool {
        matches!(
            self,
            Self::Malformed { .. }
                | Self::NotExtendedJson { .. }
                | Self::EmptyCommand
                | Self::CollectionName(_)
        )
    }
}

fn echoed(key: &str) -> String {
    key.chars().take(MAX_ECHOED_CHARS).collect()
}

/// What to send instead of a command that is not offered.
fn instead_of(command: &str) -> String {
    match command {
        "findOne" => "use `find` with \"limit\":1".to_owned(),
        "countDocuments" | "estimatedDocumentCount" => "use `count`".to_owned(),
        "mapReduce" | "group" => "use `aggregate` with a `$group` stage".to_owned(),
        "getMore" => {
            "a call reads its whole cursor: page with a `sort` and a `filter` on `_id`".to_owned()
        }
        _ => format!("use one of {}", ALLOWED_COMMANDS.join(", ")),
    }
}

/// How to do without a denied operator.
fn without(operator: &str) -> &'static str {
    match operator {
        "$out" | "$merge" => "mongo targets are read-only: drop the stage and read its input",
        _ => "server-side JavaScript is never run: use `$expr` and aggregation expressions",
    }
}
