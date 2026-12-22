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
use crate::exec::weight::buffer;

use super::grant_view::{Each, Unusable, constraints_json, subject_json};
use super::name::Name;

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
    pub except: Vec<Name>,
    /// How far a cluster grant reaches; its `database` is empty.
    #[serde(default)]
    pub scope: Option<Scope>,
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
    except: Vec<Name>,
    scope: Option<Scope>,
    expires_at: Option<DateTime<Utc>>,
}

/// A [`GrantScope`], written the same, whose namespaces have no order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    ClusterWide,
    Namespaces(BTreeSet<Name>),
}

pub(super) type Entry = (Key, Body);

/// A grant evaluation uses as an entry, moved into it like a desired one.
pub(super) fn entry(subject: Subject, grant: Grant) -> Entry {
    let scope = grant.scope.map(|scope| match scope {
        GrantScope::ClusterWide => Scope::ClusterWide,
        GrantScope::Namespaces(names) => Scope::Namespaces(names.into_iter().map(Name).collect()),
    });
    let key = Key {
        subject,
        server: grant.server,
        database: grant.database,
        action: grant.action.as_str(),
    };
    let except = grant.except.into_iter().map(Name).collect();
    (
        key,
        body(&grant.constraints, except, scope, grant.expires_at),
    )
}

/// A desired grant as an entry; `Err` names what is wrong with it.
pub(super) fn desired_entry(doc: DocGrant) -> Result<Entry, &'static str> {
    let subject = match (doc.subject.group, doc.subject.user) {
        (Some(group), None) => Subject::Group(group),
        (None, Some(user)) => Subject::User(user),
        _ => return Err("subject must name exactly one of `group` or `user`"),
    };
    let key = Key {
        subject,
        server: doc.server,
        database: doc.database,
        action: doc.action.as_str(),
    };
    Ok((
        key,
        body(&doc.constraints, doc.except, doc.scope, doc.expires_at),
    ))
}

fn body(
    constraints: &Constraints,
    mut except: Vec<Name>,
    scope: Option<Scope>,
    expires_at: Option<DateTime<Utc>>,
) -> Body {
    // A stable sort would take half the list again.
    except.sort_unstable();
    Body {
        require_reason: constraints.require_reason,
        row_limit: constraints.row_limit,
        statement_timeout_ms: constraints.statement_timeout_ms,
        except,
        scope,
        expires_at,
    }
}

/// What the entry of a grant that lists no names takes, in a list and then
/// among the [`Grouped`]: its texts, and the rest by the allocator.
pub(super) fn bare_bytes(subject: &Subject, server: &str, database: &str) -> usize {
    let (Subject::Group(name) | Subject::User(name)) = subject;
    720 + buffer(name.len()) + buffer(server.len()) + buffer(database.len())
}

/// And what the names of `entry` do.
pub(super) fn entry_bytes(entry: &Entry) -> usize {
    let (_, body) = entry;
    let namespaces = match &body.scope {
        Some(Scope::Namespaces(names)) => names.iter().map(Name::bytes).sum(),
        _ => 0,
    };
    let except = body.except.iter().map(Name::bytes).sum::<usize>();
    bare_entry_bytes(entry) + except + namespaces
}

/// Posted names are charged as they are read ([`Name`]), before their entry.
pub(super) fn bare_entry_bytes((key, _): &Entry) -> usize {
    bare_bytes(&key.subject, &key.server, &key.database)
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
