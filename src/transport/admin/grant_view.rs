//! JSON views of an evaluated grant, shared by `explain` and the
//! export/diff document so the two describe a grant identically.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value as JsonValue, json};
use uuid::Uuid;

use crate::authz::loader::has_expired;
use crate::authz::{self, LoadError};
use crate::config::schema::Subject;
use crate::config::{Constraints, Grant};
use crate::state::permissions::LiveGrant;

pub(super) fn subject_json(subject: &Subject) -> JsonValue {
    match subject {
        Subject::Group(name) => json!({ "group": name }),
        Subject::User(sub) => json!({ "user": sub }),
    }
}

pub(super) fn constraints_json(c: &Constraints) -> JsonValue {
    json!({
        "require_reason": c.require_reason,
        "row_limit": c.row_limit,
        "statement_timeout_ms": c.statement_timeout_ms,
    })
}

/// Where a grant lives: a YAML block, or a DB row by id.
#[derive(Debug, Clone, Copy)]
pub(super) enum Origin {
    Yaml,
    Db(Uuid),
}

/// The stored grants of `user_sub`, with their ids: those evaluation can use,
/// and [`unusable_json`] of the others. One of the latter denies every call of
/// that user, so it is what an operator has to see, not an error in its place.
/// Once expired at `now` it denies nothing, and is in neither.
pub(super) fn usable_grants(
    rows: impl IntoIterator<Item = (String, LiveGrant)>,
    now: DateTime<Utc>,
) -> (Vec<(Uuid, String, Grant)>, Vec<JsonValue>) {
    let mut usable = Vec::new();
    let mut unusable = Vec::new();
    for (user_sub, row) in rows {
        let id = row.id;
        match authz::to_config_grant(row.clone()) {
            Ok(grant) => usable.push((id, user_sub, grant)),
            Err(_) if has_expired(&row, now) => {}
            Err(err) => unusable.push(unusable_json(&user_sub, &row, &err)),
        }
    }
    (usable, unusable)
}

fn unusable_json(user_sub: &str, row: &LiveGrant, err: &LoadError) -> JsonValue {
    json!({
        "grant_id": row.id,
        "subject": { "user": user_sub },
        "server": row.server,
        "database": row.db_name.as_deref().unwrap_or("*"),
        "action": row.action.as_db_str(),
        "problem": err.to_string(),
    })
}

/// `{source, subject, server, database, action, constraints, …}`; optional
/// keys appear only when set, so an export round-trips into a diff body.
pub(super) fn grant_json(
    origin: Origin,
    subject: &Subject,
    grant: &Grant,
    now: DateTime<Utc>,
) -> JsonValue {
    let mut out = Map::new();
    match origin {
        Origin::Yaml => {
            out.insert("source".into(), json!("yaml"));
        }
        Origin::Db(id) => {
            out.insert("source".into(), json!("db"));
            out.insert("grant_id".into(), json!(id));
        }
    }
    out.insert("subject".into(), subject_json(subject));
    out.insert("server".into(), json!(grant.server));
    out.insert("database".into(), json!(grant.database));
    out.insert("action".into(), json!(grant.action.as_str()));
    out.insert("constraints".into(), constraints_json(&grant.constraints));
    if !grant.except.is_empty() {
        out.insert("except".into(), json!(grant.except));
    }
    if let Some(profile) = &grant.profile {
        out.insert("profile".into(), json!(profile));
    }
    if let Some(scope) = &grant.scope {
        out.insert("scope".into(), json!(scope));
    }
    if let Some(at) = grant.expires_at {
        out.insert("expires_at".into(), json!(at));
        out.insert("expired".into(), json!(!grant.is_live_at(now)));
    }
    JsonValue::Object(out)
}
