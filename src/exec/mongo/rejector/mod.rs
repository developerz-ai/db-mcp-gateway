//! Read-only enforcement for mongo commands. Gateway-side defense in depth
//! on top of the least-privilege mongo role.
//!
//! Security-required (CLAUDE.md). Spec 12 §"Mongo adapter" / lines 231–235.
//!
//! Why gateway-side at all? Mongo doesn't expose a single "READ ONLY" role
//! flag the way Postgres does. Some commands that look read-only can write
//! — `$out` and `$merge` in an aggregation pipeline materialize a result
//! collection; `$function` and `$where` execute arbitrary JavaScript with
//! side-effect potential. The connection still uses a read-only mongo role
//! as the primary guardrail; the rejector is the secondary one.
//!
//! Contract:
//!  1. The first key of the JSON object is the *command name*. Only
//!     `find`, `aggregate`, `count`, `distinct`, `listCollections` and
//!     `listIndexes` pass.
//!  2. Every other top-level key must be in that command's own allow-list
//!     ([`allowed_fields`]). This is what stops a read command from carrying
//!     session or routing state into the driver: `$db` (re-targeting the
//!     command at another database), `$readPreference`, `lsid`, `txnNumber`,
//!     `autocommit`, `startTransaction`, `writeConcern` — none is listed, so
//!     none passes.
//!  3. A data read (`find`, `aggregate`, `count`, `distinct`) must not name
//!     a `system.*` collection ([`is_system_collection`]): those hold server
//!     state (`system.profile` keeps other sessions' queries, `system.js`
//!     stored code), not application data. That holds for every collection
//!     a pipeline stage reads too ([`namespace`]).
//!  4. The denied operators — `$out`, `$merge`, `$function`, `$where`,
//!     `$accumulator`, every `$_…` server-internal one — and the stages that
//!     answer with server state are rejected at *any* depth in the document
//!     tree ([`operators`]).
//!
//! Mongo's wire format is BSON, but the gateway accepts the command as
//! JSON text (the same channel as pg's SQL string). serde_json parses it;
//! the rejector walks the resulting `serde_json::Value` tree. Sticking to
//! the JSON layer avoids pulling extended-JSON's `{$date: ...}` ambiguity
//! into the deny check; only an accepted text is then read as BSON.

use mongodb::bson::{Bson, Document};
use serde_json::Value;

mod namespace;
mod operators;
mod reason;

pub use reason::RejectReason;

/// Allowed top-level command names. The first JSON object key is the
/// command name (mongo's wire convention). Anything outside this set is
/// rejected — including writes (`insert`, `update`, `delete`, `drop`,
/// `findAndModify`, `bulkWrite`, `createIndex`) and admin commands.
const ALLOWED_COMMANDS: &[&str] = &[
    "find",
    "aggregate",
    "count",
    "distinct",
    "listCollections",
    "listIndexes",
];

/// Top-level keys each allowed command may carry besides its name. Shape and
/// read options only: no session, transaction, write-concern or routing
/// field, and no cursor-lifetime knob (`tailable`, `awaitData`,
/// `noCursorTimeout`) that would let one call pin a server cursor.
/// `maxTimeMS` and `comment` are accepted but always overwritten by the
/// gateway (budget and cancel marker).
fn allowed_fields(command: &str) -> &'static [&'static str] {
    match command {
        "find" => &[
            "filter",
            "sort",
            "projection",
            "hint",
            "skip",
            "limit",
            "batchSize",
            "singleBatch",
            "comment",
            "maxTimeMS",
            "max",
            "min",
            "returnKey",
            "showRecordId",
            "allowPartialResults",
            "collation",
            "allowDiskUse",
            "let",
        ],
        "aggregate" => &[
            "pipeline",
            "cursor",
            "allowDiskUse",
            "maxTimeMS",
            "collation",
            "hint",
            "comment",
            "let",
        ],
        "count" => &[
            "query",
            "limit",
            "skip",
            "hint",
            "maxTimeMS",
            "collation",
            "comment",
        ],
        "distinct" => &["key", "query", "collation", "comment", "hint", "maxTimeMS"],
        "listCollections" => &[
            "filter",
            "nameOnly",
            "authorizedCollections",
            "cursor",
            "comment",
            "maxTimeMS",
        ],
        "listIndexes" => &["cursor", "comment", "maxTimeMS"],
        _ => &[],
    }
}

/// Whether the command in `json` is one that takes the top-level `field`.
pub(super) fn takes_field(json: &str, field: &str) -> bool {
    let command: Option<Value> = serde_json::from_str(json).ok();
    command
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|object| object.keys().next())
        .is_some_and(|name| allowed_fields(name).contains(&field))
}

/// Read-only enforcement for a mongo command. Returns `Ok(())` iff the
/// command name is in [`ALLOWED_COMMANDS`], every other top-level key is in
/// its [`allowed_fields`], no refused operator appears anywhere in the
/// parsed tree, AND the text reads as BSON.
pub fn validate_command(json: &str) -> Result<(), RejectReason> {
    parse_command(json).map(drop)
}

/// [`validate_command`], carrying the accepted command as the document to
/// send: the text judged and the text run are one.
pub(super) fn parse_command(json: &str) -> Result<Document, RejectReason> {
    let value: Value = serde_json::from_str(json).map_err(|err| RejectReason::Malformed {
        line: err.line(),
        column: err.column(),
    })?;
    let command = check_command(&value)?;
    let document: Document =
        serde_json::from_str(json).map_err(|err| RejectReason::NotExtendedJson {
            line: err.line(),
            column: err.column(),
        })?;
    check_target(command, document.get(command))?;
    Ok(document)
}

/// The name of the command in `value`, when nothing it holds is refused.
fn check_command(value: &Value) -> Result<&'static str, RejectReason> {
    let object = value.as_object().ok_or(RejectReason::EmptyCommand)?;

    // Mongo wire convention: the first field is the command name.
    let requested = object.keys().next().ok_or(RejectReason::EmptyCommand)?;
    let Some(command) = ALLOWED_COMMANDS.iter().copied().find(|c| c == requested) else {
        return Err(RejectReason::DisallowedCommand(requested.clone()));
    };
    let allowed = allowed_fields(command);
    if let Some(field) = object
        .keys()
        .skip(1)
        .find(|k| !allowed.contains(&k.as_str()))
    {
        return Err(RejectReason::DisallowedField {
            command: command.to_owned(),
            field: field.clone(),
        });
    }
    namespace::check_namespaces(command, value)?;
    operators::check_operators(value)?;
    Ok(command)
}

/// The collection `command` reads: a plain name, so that neither a UUID
/// (which names any collection, a `system.*` one included) nor another BSON
/// type reaches the server in its place. `aggregate: 1` reads none, however
/// Extended JSON spells the number: judged is the value that is sent.
fn check_target(command: &'static str, target: Option<&Bson>) -> Result<(), RejectReason> {
    match target {
        _ if command == "listCollections" => Ok(()),
        Some(Bson::String(name)) if command != "listIndexes" && is_system_collection(name) => {
            Err(RejectReason::SystemCollection(command.to_owned()))
        }
        Some(Bson::String(_)) => Ok(()),
        Some(Bson::Int32(1) | Bson::Int64(1)) if command == "aggregate" => Ok(()),
        Some(Bson::Double(n)) if command == "aggregate" && *n == 1.0 => Ok(()),
        _ => Err(RejectReason::CollectionName(command)),
    }
}

/// A collection under Mongo's reserved `system.` prefix.
pub fn is_system_collection(name: &str) -> bool {
    name.starts_with("system.")
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod namespace_tests;

#[cfg(test)]
mod refusal_tests;
