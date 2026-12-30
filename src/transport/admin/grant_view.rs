//! JSON views of an evaluated grant, shared by `explain` and the
//! export/diff document so the two describe a grant identically.

use chrono::{DateTime, Utc};
use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value as JsonValue, json};
use uuid::Uuid;

use crate::authz::loader::has_expired;
use crate::authz::{self, LoadError};
use crate::config::schema::{ReasonPattern, Subject};
use crate::config::{Constraints, Grant};
use crate::exec::{answer_memory::AnswerMemory, weight::buffer};
use crate::state::permissions::LiveGrant;

pub(super) fn subject_json(subject: &Subject) -> JsonValue {
    match subject {
        Subject::Group(name) => json!({ "group": name }),
        Subject::User(sub) => json!({ "user": sub }),
    }
}

pub(super) fn constraints_json(c: &Constraints) -> JsonValue {
    let sources = c.reason_patterns.as_slice().iter().map(|pattern| pattern.source());
    constraint_fields(c.require_reason, c.row_limit, c.statement_timeout_ms, sources)
}

pub(super) fn constraint_fields<'a>(
    require_reason: bool,
    row_limit: Option<u32>,
    statement_timeout_ms: Option<u32>,
    mut sources: impl ExactSizeIterator<Item = &'a str>,
) -> JsonValue {
    let mut out = json!({ "require_reason": require_reason, "row_limit": row_limit,
                          "statement_timeout_ms": statement_timeout_ms });
    match sources.len() {
        0 => {},
        1 => out["reason_pattern"] = json!(sources.next()),
        _ => out["reason_pattern"] = JsonValue::Array(sources.map(JsonValue::from).collect()),
    }
    out
}

/// Diff input keeps only sources, not one compiled regex per posted pattern.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct DocConstraints {
    require_reason: bool,
    row_limit: Option<u32>,
    statement_timeout_ms: Option<u32>,
    #[serde(rename = "reason_pattern", deserialize_with = "read_sources")]
    reason_sources: Vec<String>,
}

impl std::fmt::Debug for DocConstraints {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocConstraints").finish_non_exhaustive()
    }
}

impl DocConstraints {
    pub(super) fn from_grant(c: &Constraints) -> Self {
        Self {
            require_reason: c.require_reason,
            row_limit: c.row_limit,
            statement_timeout_ms: c.statement_timeout_ms,
            reason_sources: c.reason_patterns.as_slice().iter()
                .map(|pattern| pattern.source().to_owned()).collect(),
        }
    }

    pub(super) fn source_bytes(&self) -> usize {
        self.reason_sources.iter().map(|text| source_bytes(text)).sum()
    }

    pub(super) fn json(&self) -> JsonValue {
        constraint_fields(self.require_reason, self.row_limit, self.statement_timeout_ms,
                          self.reason_sources.iter().map(String::as_str))
    }
}

fn read_sources<'de, D: Deserializer<'de>>(de: D) -> Result<Vec<String>, D::Error> {
    struct Sources;
    impl<'de> Visitor<'de> for Sources {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("a reason_pattern string or array of strings")
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
            let pattern = ReasonPattern::parse(text).map_err(E::custom)?;
            collect_sources(std::iter::once(Ok(pattern)))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            collect_sources(std::iter::from_fn(|| seq.next_element().transpose()))
        }
    }
    de.deserialize_any(Sources)
}

fn collect_sources<E: de::Error>(
    patterns: impl Iterator<Item = Result<ReasonPattern, E>>,
) -> Result<Vec<String>, E> {
    let mut sources = Vec::new();
    for pattern in patterns {
        let pattern = pattern?;
        let text = pattern.source();
        AnswerMemory::charge(source_bytes(text))
            .map_err(|_| E::custom("no memory for reason_pattern"))?;
        sources.push(text.to_owned());
    }
    sources.sort_unstable();
    sources.dedup();
    sources.shrink_to_fit();
    Ok(sources)
}

pub(super) fn source_bytes(text: &str) -> usize {
    buffer(text.len()) + 4 * size_of::<String>()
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
