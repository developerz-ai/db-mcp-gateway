//! What a driver error becomes, and the text kept for a command the Mongo
//! server refused.
//!
//! The server's `errmsg` echoes the command — filter values included — and,
//! for an error raised while documents were read, values from those
//! documents. So, as on Postgres (`pg/redact.rs`), the sentence is the
//! gateway's, keyed by the server's error code, and the one name added is a
//! field name or operator the caller's own command spells as a key, kept
//! only for codes the server raises while parsing the command, before any
//! document is read.

use std::sync::atomic::Ordering;

use mongodb::error::{Error as MongoError, ErrorKind};
use serde_json::Value;

use super::super::adapter::ExecError;
use super::super::rejection::DbRejection;
use super::MongoAdapter;
use super::rejector::takes_field;
use super::spelling::near_operators;

/// Server error codes ([`mongodb::error::CommandError::code`]) with a
/// mapping of their own.
const MAX_TIME_MS_EXPIRED: i32 = 50;
const UNAUTHORIZED: i32 = 13;
/// `Interrupted`: a `killOp` that is not this gateway's timeout.
const INTERRUPTED: i32 = 11601;

/// Replies about the server's own state — unreachable members, a shutdown,
/// an election under way, a cursor that went between two of its batches —
/// which no change to the command can fix. The driver's own list of what a
/// read may be repeated after is among them.
const SERVER_STATE: &[i32] = &[
    6,     // HostUnreachable
    7,     // HostNotFound
    43,    // CursorNotFound
    89,    // NetworkTimeout
    91,    // ShutdownInProgress
    133,   // FailedToSatisfyReadPreference
    134,   // ReadConcernMajorityNotAvailableYet
    136,   // CappedPositionLost
    175,   // QueryPlanKilled: an index or the collection was dropped meanwhile
    189,   // PrimarySteppedDown
    262,   // ExceededTimeLimit
    9001,  // SocketException
    10107, // NotWritablePrimary
    11600, // InterruptedAtShutdown
    11602, // InterruptedDueToReplStateChange
    13435, // NotPrimaryNoSecondaryOk
    13436, // NotPrimaryOrSecondary
];

impl MongoAdapter {
    /// Map a driver error to [`ExecError`], same semantics as the pg side:
    ///
    /// - `maxTimeMS` exhaustion (code 50, `MaxTimeMSExpired`) → `Timeout`.
    /// - The role lacks a privilege the command needs (code 13,
    ///   `Unauthorized`) → a `13` rejection, `permission_denied` to the
    ///   agent. Gateway wording only: the server's message echoes the
    ///   command, filter values included.
    /// - A reply about the server's state ([`SERVER_STATE`]) → `Unavailable`:
    ///   the command is fine, and a rewrite of it would fail the same way.
    /// - The operation was killed on the server → `Cancelled`.
    /// - Rejected credentials → `Connection`, and the adapter goes stale so
    ///   the registry re-opens it with a freshly resolved password.
    /// - Connection / IO / selection failures → `Unavailable`.
    /// - Any other server refusal → a rejection with its code and the
    ///   gateway's wording (see [`command_rejection`]); `command` is the
    ///   caller's JSON, the only place a name may come from.
    /// - Anything else → `Sql`.
    ///
    /// Never renders the driver error: only its kind is logged.
    pub(super) fn classify(&self, err: MongoError, command: &str) -> ExecError {
        let (kind, mapped) = match err.kind.as_ref() {
            ErrorKind::Command(cmd_err) if cmd_err.code == MAX_TIME_MS_EXPIRED => {
                ("command", ExecError::Timeout)
            }
            ErrorKind::Command(cmd_err) if cmd_err.code == UNAUTHORIZED => (
                "unauthorized",
                ExecError::Rejected(DbRejection::new("13", "not authorized", "")),
            ),
            ErrorKind::Command(cmd_err) if SERVER_STATE.contains(&cmd_err.code) => {
                ("server_state", ExecError::Unavailable)
            }
            ErrorKind::Command(cmd_err) if cmd_err.code == INTERRUPTED => {
                ("interrupted", ExecError::Cancelled)
            }
            ErrorKind::Authentication { .. } => {
                self.stale.store(true, Ordering::Relaxed);
                ("authentication", ExecError::Connection)
            }
            ErrorKind::Io(_) => ("io", ExecError::Unavailable),
            ErrorKind::ConnectionPoolCleared { .. } => ("pool_cleared", ExecError::Unavailable),
            ErrorKind::DnsResolve { .. } => ("dns", ExecError::Unavailable),
            ErrorKind::ServerSelection { .. } => ("server_selection", ExecError::Unavailable),
            ErrorKind::Command(cmd_err) => (
                "command",
                ExecError::Rejected(command_rejection(cmd_err.code, &cmd_err.message, command)),
            ),
            _ => ("other", ExecError::Sql),
        };
        let code = match err.kind.as_ref() {
            ErrorKind::Command(cmd_err) => cmd_err.code,
            _ => 0,
        };
        tracing::warn!(error_kind = kind, code, "target command failed");
        mapped
    }
}

/// Wording for one server error code; anything else gets [`UNKNOWN`].
const BY_CODE: &[(i32, &str)] = &[
    (2, "bad value in the command"),
    (9, "the command could not be parsed"),
    (14, "type mismatch"),
    (20, "not supported by this deployment"),
    (26, "collection does not exist"),
    (27, "no index can serve this; `$text` needs a text index"),
    (72, "invalid command option"),
    (73, "invalid collection name"),
    (96, "operation failed"),
    (
        146,
        "an expression outgrew its memory limit; reduce its input",
    ),
    (166, "not supported on a view"),
    (168, "unrecognized expression operator"),
    (241, "value conversion failed"),
    (292, "query exceeded its memory limit; set allowDiskUse"),
    (10334, "a document outgrew 16 MB; project fewer fields"),
    (15952, "unrecognized `$group` accumulator"),
    (15975, "a sort order must be 1 or -1"),
    (15998, "invalid field path"),
    (16410, "field path must not start with `$`"),
    (
        17217,
        "the distinct values outgrew 16 MB; use aggregate with `$group`",
    ),
    (17276, "undefined `$$` variable; declare it in `let`"),
    (31249, "projection path collision"),
    (31250, "projection path collision"),
    (31325, "unrecognized expression operator"),
    (40323, "a pipeline stage must hold exactly one field"),
    (40324, "unrecognized pipeline stage"),
    (40414, "a required field is missing"),
    (51024, "value out of range"),
    (51091, "invalid regular expression"),
];

const UNKNOWN: &str = "command rejected by the database";

/// Codes raised while the server parses the command: their `errmsg` quotes
/// the command, never a document.
const PARSE_CODES: &[i32] = &[
    2, 9, 168, 15952, 15998, 16410, 31249, 31250, 31325, 40323, 40324,
];

/// Longest name kept; a longer one is not named at all.
const MAX_NAME_CHARS: usize = 128;

/// A refused command as the agent and the audit row see it: the code, the
/// gateway's wording and at most one name from `command` (the caller's
/// JSON), with the operators spelled like it when it is an unknown one.
pub(super) fn command_rejection(code: i32, errmsg: &str, command: &str) -> DbRejection {
    let wording = BY_CODE
        .iter()
        .find(|(known, _)| *known == code)
        .map_or(UNKNOWN, |(_, text)| *text);
    let name = command_field_in(errmsg, command).or_else(|| {
        PARSE_CODES
            .contains(&code)
            .then(|| key_named_in(errmsg, command))
            .flatten()
    });
    let Some(name) = name else {
        return DbRejection::new(&code.to_string(), wording, "");
    };
    let near = if name.starts_with('$') && unknown_operator(errmsg) {
        near_operators(&name)
    } else {
        Vec::new()
    };
    DbRejection::new(&code.to_string(), &format!("{wording}: {name}"), "").with_near_misses(near)
}

/// Whether the server says the operator it names does not exist, rather than
/// that it was used wrongly.
fn unknown_operator(errmsg: &str) -> bool {
    let errmsg = errmsg.to_ascii_lowercase();
    ["unknown", "unrecognized"]
        .iter()
        .any(|word| errmsg.contains(word))
}

/// The top-level field of `command` that `errmsg` is about, when it is the
/// command parser's own message, whatever its code: `BSON field
/// '<Command>.<field>' is …`, raised before any document is read. Only a
/// name the gateway's own allow-list spells is taken from it.
fn command_field_in(errmsg: &str, command: &str) -> Option<String> {
    let (path, _) = errmsg.strip_prefix("BSON field '")?.split_once('\'')?;
    let field = path.rsplit('.').next()?;
    takes_field(command, field).then(|| field.to_owned())
}

/// The key of `command` that `errmsg` names last, as a whole word: the
/// server words a nested error outermost first (`Invalid $project :: caused
/// by :: Unrecognized expression '$fooo'`).
fn key_named_in(errmsg: &str, command: &str) -> Option<String> {
    let value: Value = serde_json::from_str(command).ok()?;
    let mut keys = Vec::new();
    collect_keys(&value, &mut keys);
    errmsg
        .split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '$' | '.' | '-')))
        .rev()
        .filter(|word| !word.is_empty() && word.chars().count() <= MAX_NAME_CHARS)
        .find(|word| keys.contains(word))
        .map(str::to_owned)
}

fn collect_keys<'v>(value: &'v Value, keys: &mut Vec<&'v str>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                keys.push(key);
                collect_keys(child, keys);
            }
        }
        Value::Array(items) => items.iter().for_each(|item| collect_keys(item, keys)),
        _ => {}
    }
}

#[cfg(test)]
#[path = "error_tests.rs"]
mod tests;
