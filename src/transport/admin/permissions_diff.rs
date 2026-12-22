//! Pure diff of a desired permissions document against the effective one.
//! Grants are compared by key `(subject, server, database, action)`; a key
//! present on both sides with different bodies (constraints, `except`,
//! `scope`, `expires_at`) is a change. Several grants under one key compare as a
//! sorted list, so duplicates are a difference too.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value as JsonValue, json};

use crate::config::schema::{GrantScope, Subject};
use crate::config::{Action, Constraints, Grant};
use crate::exec::answer_memory::{AnswerMemory, Full};
use crate::exec::weight::buffer;

use super::grant_view::{Each, Unusable, constraints_json, subject_json};

/// `{"group": …}` or `{"user": …}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubjectDoc {
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub user: Option<String>,
}

/// One grant of a desired document — the export's own shape, so an export
/// edited and posted back diffs cleanly. Export-only keys (`source`,
/// `grant_id`, `expired`, `profile`) are accepted and ignored: a profile is
/// already folded into `constraints`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocGrant {
    pub subject: SubjectDoc,
    pub server: String,
    pub database: String,
    pub action: Action,
    #[serde(default)]
    pub constraints: Constraints,
    #[serde(default)]
    pub except: Vec<String>,
    /// How far a cluster grant reaches; its `database` is empty.
    #[serde(default)]
    pub scope: Option<GrantScope>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "source")]
    pub _source: Option<String>,
    #[serde(default, rename = "grant_id")]
    pub _grant_id: Option<uuid::Uuid>,
    #[serde(default, rename = "expired")]
    pub _expired: Option<bool>,
    #[serde(default, rename = "profile")]
    pub _profile: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Key {
    subject: Subject,
    server: String,
    database: String,
    action: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Body {
    require_reason: bool,
    row_limit: Option<u32>,
    statement_timeout_ms: Option<u32>,
    except: Vec<String>,
    scope: Option<Scope>,
    expires_at: Option<DateTime<Utc>>,
}

/// A [`GrantScope`], written the same, whose namespaces have no order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Scope {
    ClusterWide,
    Namespaces(BTreeSet<String>),
}

impl From<&GrantScope> for Scope {
    fn from(scope: &GrantScope) -> Self {
        match scope {
            GrantScope::ClusterWide => Self::ClusterWide,
            GrantScope::Namespaces(names) => Self::Namespaces(names.iter().cloned().collect()),
        }
    }
}

pub(super) type Entry = (Key, Body);

pub(super) fn entry(subject: &Subject, grant: &Grant) -> Entry {
    let mut except = grant.except.clone();
    except.sort();
    let c = &grant.constraints;
    (
        Key {
            subject: subject.clone(),
            server: grant.server.clone(),
            database: grant.database.clone(),
            action: grant.action.as_str(),
        },
        Body {
            require_reason: c.require_reason,
            row_limit: c.row_limit,
            statement_timeout_ms: c.statement_timeout_ms,
            except,
            scope: grant.scope.as_ref().map(Scope::from),
            expires_at: grant.expires_at,
        },
    )
}

/// A desired grant as an entry; `Err` names what is wrong with it.
pub(super) fn desired_entry(doc: DocGrant) -> Result<Entry, String> {
    let subject = match (doc.subject.group, doc.subject.user) {
        (Some(group), None) => Subject::Group(group),
        (None, Some(user)) => Subject::User(user),
        _ => return Err("subject must name exactly one of `group` or `user`".into()),
    };
    let mut grant = Grant::new(&doc.server, &doc.database, doc.action, doc.constraints);
    grant.except = doc.except;
    grant.scope = doc.scope;
    grant.expires_at = doc.expires_at;
    Ok(entry(&subject, &grant))
}

/// One grant of a desired document as it is read: an entry, or what is wrong
/// with it. There is no reading on where there is no memory for more.
#[derive(Debug, Deserialize)]
#[serde(try_from = "DocGrant")]
pub struct Desired(pub(super) Result<Entry, String>);

impl TryFrom<DocGrant> for Desired {
    type Error = &'static str;

    fn try_from(doc: DocGrant) -> Result<Self, Self::Error> {
        let entry = desired_entry(doc);
        let bytes = entry.as_ref().map_or(ENTRY_BYTES, entry_bytes);
        AnswerMemory::charge(bytes).map_err(|_| "no memory for the document")?;
        Ok(Self(entry))
    }
}

/// What an entry takes beside its texts, in a list and then among the
/// [`Grouped`], by the allocator.
const ENTRY_BYTES: usize = 720;
/// And each name it lists: in a tree a little more than its place.
const LISTED_BYTES: usize = 32;

fn entry_bytes((key, body): &Entry) -> usize {
    let (Subject::Group(subject) | Subject::User(subject)) = &key.subject;
    let texts = [subject, &key.server, &key.database].map(|text| buffer(text.capacity()));
    let listed = |name: &String| LISTED_BYTES + buffer(name.capacity());
    let namespaces = match &body.scope {
        Some(Scope::Namespaces(names)) => names.iter().map(listed).sum(),
        _ => 0,
    };
    let except: usize = body.except.iter().map(listed).sum();
    ENTRY_BYTES + texts.iter().sum::<usize>() + except + namespaces
}

pub(super) fn charged_entry(entry: Entry) -> Result<Entry, Full> {
    AnswerMemory::charge(entry_bytes(&entry))?;
    Ok(entry)
}

type Grouped = BTreeMap<Key, Vec<Body>>;

/// `{add, remove, change, unchanged, unusable}`.
pub(super) struct Diff {
    current: Grouped,
    desired: Grouped,
    unusable: Vec<Unusable>,
}

impl Diff {
    pub(super) fn new(current: Vec<Entry>, desired: Vec<Entry>, unusable: Vec<Unusable>) -> Self {
        Self {
            current: group(current),
            desired: group(desired),
            unusable,
        }
    }
}

impl Serialize for Diff {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let Self {
            current,
            desired,
            unusable,
        } = self;
        let both = desired
            .iter()
            .filter_map(|(key, want)| Some((key, current.get(key)?, want)));
        let change = both.clone().filter(|(_, have, want)| have != want);
        let change = change.map(|(key, have, want)| Change {
            key: render_key(key),
            current: Each(have.iter().map(render_body)),
            desired: Each(want.iter().map(render_body)),
        });
        let unchanged = both.filter(|(_, have, want)| have == want);
        let unchanged: usize = unchanged.map(|(_, _, want)| want.len()).sum();
        let mut out = serializer.serialize_map(Some(5))?;
        out.serialize_entry("add", &Each(only_in(desired, current)))?;
        out.serialize_entry("remove", &Each(only_in(current, desired)))?;
        out.serialize_entry("change", &Each(change))?;
        out.serialize_entry("unchanged", &unchanged)?;
        out.serialize_entry("unusable", unusable)?;
        out.end()
    }
}

#[derive(Serialize)]
struct Change<C, D> {
    key: JsonValue,
    current: C,
    desired: D,
}

/// The grants of `one` whose key `other` does not have.
fn only_in(one: &Grouped, other: &Grouped) -> impl Iterator<Item = JsonValue> + Clone {
    one.iter()
        .filter(|(key, _)| !other.contains_key(*key))
        .flat_map(|(key, bodies)| bodies.iter().map(move |body| render(key, body)))
}

fn group(entries: Vec<Entry>) -> Grouped {
    let mut grouped = Grouped::new();
    for (key, body) in entries {
        // Mostly one, where a `Vec` left to itself has room for four.
        let bodies = grouped.entry(key);
        bodies.or_insert_with(|| Vec::with_capacity(1)).push(body);
    }
    grouped.values_mut().for_each(|bodies| bodies.sort());
    grouped
}

fn render_key(key: &Key) -> JsonValue {
    json!({
        "subject": subject_json(&key.subject),
        "server": key.server,
        "database": key.database,
        "action": key.action,
    })
}

fn render_body(body: &Body) -> JsonValue {
    let mut out = json!({
        "constraints": constraints_json(&Constraints {
            require_reason: body.require_reason,
            row_limit: body.row_limit,
            statement_timeout_ms: body.statement_timeout_ms,
        }),
        "except": body.except,
        "expires_at": body.expires_at,
    });
    // Like the export: on a cluster grant only.
    if let Some(scope) = &body.scope {
        out["scope"] = json!(scope);
    }
    out
}

fn render(key: &Key, body: &Body) -> JsonValue {
    let mut out = render_key(key);
    if let (Some(map), JsonValue::Object(body)) = (out.as_object_mut(), render_body(body)) {
        map.extend(body);
    }
    out
}

#[cfg(test)]
#[path = "permissions_diff_tests.rs"]
mod tests;
