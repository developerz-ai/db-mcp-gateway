//! Whether a name is one the guard refuses, and why.

use std::borrow::Cow;

use super::denied_names::Denied::{self, Exact, OrColumn, Prefix};
use super::denied_names::{BACKGROUND, DENIED_FUNCTIONS, DENIED_RELATIONS, DENIED_SCHEMAS, Family};

/// The denylist entry a call of `name` falls under, as the error reports it.
pub(super) fn denied_function(name: &str) -> Option<&'static str> {
    find(DENIED_FUNCTIONS, name).map(Denied::label)
}

/// The denylist entry `x.name` falls under. Postgres calls `name(x)` when
/// `x` has no such column, whatever `x` is.
pub(super) fn denied_attribute(name: &str) -> Option<&'static str> {
    find(DENIED_FUNCTIONS, name)
        .filter(|denied| !matches!(denied, OrColumn(_)))
        .map(Denied::label)
}

pub(super) fn denied_relation(name: &str) -> Option<&'static str> {
    find(DENIED_RELATIONS, name).map(Denied::label)
}

/// The label of the denied schema `name` is, if any.
pub(super) fn denied_schema(name: &str) -> Option<&'static str> {
    DENIED_SCHEMAS
        .iter()
        .find_map(|(schema, label)| same_name(name, schema).then_some(*label))
}

/// Why the entry reported as `label` is refused.
pub(super) fn why_denied(label: &str) -> &'static str {
    DENIED_FUNCTIONS
        .iter()
        .chain(DENIED_RELATIONS)
        .find(|family| family.names.iter().any(|denied| denied.label() == label))
        .map_or(BACKGROUND, |family| family.why)
}

/// The first entry `name` falls under.
fn find(families: &[Family], name: &str) -> Option<Denied> {
    let name = folded(name);
    let mut entries = families.iter().flat_map(|family| family.names);
    entries.find(|denied| denied.matches(&name)).copied()
}

/// Whether Postgres may read `name` as `known`, which is lower-case ASCII.
/// It folds ASCII letters and, in a database with a single-byte encoding,
/// what the locale folds: in a Turkish one `İ` is an upper-case `i`.
pub(super) fn same_name(name: &str, known: &str) -> bool {
    folded(name).eq_ignore_ascii_case(known)
}

fn folded(name: &str) -> Cow<'_, str> {
    if name.is_ascii() {
        return name.into();
    }
    name.replace('İ', "i").into()
}

impl Denied {
    /// Whether the [`folded`] `name` falls under this entry.
    fn matches(self, name: &str) -> bool {
        match self {
            Exact(exact) | OrColumn(exact) => name.eq_ignore_ascii_case(exact),
            Prefix(prefix, _) => name
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix)),
        }
    }

    /// As the refusal reports it.
    fn label(self) -> &'static str {
        match self {
            Exact(name) | OrColumn(name) | Prefix(_, name) => name,
        }
    }
}
