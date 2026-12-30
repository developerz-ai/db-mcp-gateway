//! JSON views of an evaluated grant, shared by `explain` and the
//! export/diff document so the two describe a grant identically.

use chrono::{DateTime, Utc};
use serde::{Serialize, Serializer};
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
    policy_constraints_json(
        c.requires_reason(),
        c.row_limit,
        c.statement_timeout_ms,
        policy_pattern_sources(c),
    )
}

pub(super) fn policy_pattern_sources(c: &Constraints) -> std::collections::BTreeSet<&str> {
    c.reason_patterns
        .sources()
        .map(crate::config::shown)
        .collect()
}

pub(super) fn policy_constraints_json<'a>(
    require_reason: bool,
    row_limit: Option<u32>,
    statement_timeout_ms: Option<u32>,
    patterns: impl IntoIterator<Item = &'a str>,
) -> JsonValue {
    let mut value = json!({
        "require_reason": require_reason,
        "row_limit": row_limit,
        "statement_timeout_ms": statement_timeout_ms,
    });
    let patterns: Vec<_> = patterns.into_iter().map(crate::config::shown).collect();
    if !patterns.is_empty() {
        value["reason_patterns"] = json!(patterns);
    }
    value
}

/// A list whose items are made as they are written, one at a time: in memory
/// they take several times what their text does.
pub(super) struct Each<I>(pub I);

impl<I: Iterator<Item: Serialize> + Clone> Serialize for Each<I> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.clone())
    }
}

/// Where a grant lives: a YAML block, or a DB row by id.
#[derive(Debug, Clone, Copy)]
pub(super) enum Origin {
    Yaml,
    Db(Uuid),
}

/// A stored grant evaluation cannot use, with its owner, and why.
pub(super) struct Unusable(pub (String, LiveGrant), LoadError);

impl Serialize for Unusable {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self((user_sub, row), err) = self;
        json!({
            "grant_id": row.id,
            "subject": { "user": user_sub },
            "server": row.server,
            "database": row.db_name.as_deref().unwrap_or("*"),
            "action": row.action.as_db_str(),
            "problem": err.to_string(),
        })
        .serialize(serializer)
    }
}

/// The stored grants of `user_sub`, with their ids: those evaluation can use,
/// and the others. One of the latter denies every call of that user, so it is
/// what an operator has to see, not an error in its place. Once expired at
/// `now` it denies nothing, and is in neither.
pub(super) fn usable_grants(
    rows: impl IntoIterator<Item = (String, LiveGrant)>,
    now: DateTime<Utc>,
) -> (Vec<(Uuid, String, Grant)>, Vec<Unusable>) {
    let mut usable = Vec::new();
    let mut unusable = Vec::new();
    for (user_sub, row) in rows {
        let id = row.id;
        match authz::to_config_grant(row.clone()) {
            Ok(grant) => usable.push((id, user_sub, grant)),
            Err(_) if has_expired(&row, now) => {}
            Err(err) => unusable.push(Unusable((user_sub, row), err)),
        }
    }
    (usable, unusable)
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
