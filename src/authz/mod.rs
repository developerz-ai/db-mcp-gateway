//! Authorization: group-grant evaluation for MCP tool calls.
//!
//! `can_see_server` (used by `list_servers`) gives a binary visible/hidden
//! answer. `evaluate(action, server, database)` is the canonical per-call
//! check — used by every action-gated tool from #4 onward. It returns either
//! `Decision::Allow { constraints }` (merged most-restrictively across every
//! matching grant) or `Decision::Deny`. "Matching" is scoped to the requested
//! action: a grant whose action does not include it neither allows the call
//! nor contributes constraints (`action_scope_proptests`).
//!
//! `evaluate_effective` / `can_see_server_effective` (since #49) fold a
//! per-identity slice of DB-loaded grants into the same merge engine. The
//! YAML and DB sources are symmetric — neither source is privileged, the
//! most-restrictive constraint always wins on overlap.
//!
//! Security-required (see CLAUDE.md). The contract: a request is allowed iff
//! *some* grant matches. Absence of a matching grant denies — no implicit
//! upgrade from group membership alone (spec 06 §Evaluation). Most-restrictive
//! merging means being in two groups never *upgrades* your access.

#[cfg(test)]
mod action_scope_proptests;
pub mod cache;
#[cfg(test)]
mod decision_proptests;
pub mod effective;
#[cfg(test)]
mod effective_proptests;
#[cfg(test)]
mod evaluate_tests;
pub mod loader;
#[cfg(test)]
mod merge_proptests;
#[cfg(test)]
mod named_only_tests;
pub mod patch;
#[cfg(test)]
mod patch_proptests;
#[cfg(test)]
mod proptest_support;
#[cfg(test)]
mod reference_proptests;
#[cfg(test)]
mod resolver_proptests;
#[cfg(test)]
mod subject_proptests;
#[cfg(test)]
mod wildcard_proptests;

pub use cache::PermissionsCache;
pub use effective::{
    GrantSource, MatchedGrant, can_see_server_at, can_see_server_effective, decide,
    evaluate_effective, evaluate_effective_at, live_grants, matching_grants,
};
pub use loader::{LoadError, load_db_grants_for, to_config_grant};
pub use patch::ConstraintsPatch;

use crate::auth::{Identity, IdentityKind};
use crate::config::schema::Subject;
use crate::config::{Action, Constraints, Grant, GrantScope, Permission, Server, ServerKind};

pub use crate::config::schema::CLUSTER_WIDE_TARGET;

/// Outcome of an `evaluate` call. `Allow` carries the merged constraints the
/// executor must enforce (statement timeout, row limit, reason requirement).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow { constraints: Constraints },
    Deny,
}

/// Returns true iff `identity` has at least one grant that can actually apply
/// to `server` — i.e. the grant targets this server (or `*`) AND names a
/// database that exists on it (or `*`). Used to filter the `list_servers`
/// output so a user never learns of a server they have zero usable grants on.
///
/// A grant whose database doesn't exist on the matched server is treated as
/// non-applicable. Otherwise a stale grant on `database: app-typo` would still
/// reveal the server in `list_servers`, even though no real action against it
/// could ever succeed.
pub fn can_see_server(identity: &Identity, server: &Server, permissions: &[Permission]) -> bool {
    can_see_server_effective(identity, server, permissions, &[])
}

/// Per-call authz check. The action passed is what the *tool* needs; matching
/// grants are those whose action *includes* the requested one (see
/// `Action::includes` — `query_write` ⊇ `query_read` ⊇ `schema_read`).
pub fn evaluate(
    identity: &Identity,
    action: Action,
    server: &str,
    database: &str,
    permissions: &[Permission],
) -> Decision {
    evaluate_effective(identity, action, server, database, permissions, &[])
}

/// Helper: check if a grant allows viewing a server (used by both
/// can_see_server variants). Verifies server name matches and database
/// exists on that server; whether the grant is the caller's and still live is
/// [`live_grants`]' to say.
///
/// A cluster is visible only through a grant that names it: a wildcard meant
/// for databases reveals nothing about it.
pub fn grant_can_see(grant: &Grant, server: &Server) -> bool {
    let is_cluster = server.kind == ServerKind::Kubernetes;
    if grant.action.is_named_only() || is_cluster {
        let scope = named_scope(grant, grant.action, &server.name);
        return is_cluster && scope.is_some_and(GrantScope::reaches_something);
    }
    let server_match = grant.server == "*" || grant.server == server.name;
    if !server_match {
        return false;
    }
    // A bare `*` keeps revealing a server that declares no database yet; an
    // `except:` list reveals it only while some database escapes the list.
    (grant.database == "*" && grant.except.is_empty())
        || server
            .databases
            .iter()
            .any(|db| grant.covers_database(&db.name))
}

/// Helper: check if a grant applies to an action on a server/database pair.
/// Used by both evaluate variants. Expiry is not judged here, but by
/// [`live_grants`].
///
/// For the cluster actions `database` is the namespace asked about, or
/// [`CLUSTER_WIDE_TARGET`]; see [`named_grant_applies`].
pub fn grant_applies(grant: &Grant, action: Action, server: &str, database: &str) -> bool {
    if action.is_named_only() || grant.action.is_named_only() {
        return named_grant_applies(grant, action, server, database);
    }
    (grant.server == "*" || grant.server == server)
        && grant.covers_database(database)
        && grant.action.includes(action)
}

/// `cluster_read`, `cluster_act`, `mint`: the grant must name this very action
/// and server, and its scope must reach the target.
fn named_grant_applies(grant: &Grant, action: Action, server: &str, target: &str) -> bool {
    named_scope(grant, action, server).is_some_and(|scope| scope.covers_namespace(target))
}

/// How far `grant` reaches for `action` on `server`, when it is a grant of
/// that named-only action there. No `*` on either side of the comparison is a
/// wildcard here: a grant on server `*` covers nothing, even should a config
/// get past boot with one.
fn named_scope<'a>(grant: &'a Grant, action: Action, server: &str) -> Option<&'a GrantScope> {
    let names_it =
        action.is_named_only() && grant.action == action && grant.server == server && server != "*";
    grant.scope.as_ref().filter(|_| names_it)
}

/// Does a `permissions:` block's subject cover `identity`? A group block
/// matches a carried group claim; a `user:` block matches only an SSO
/// session with that exact `sub` — a service identity's authority is its one
/// YAML group, nothing keyed on its name (spec 14).
pub fn subject_matches(subject: &Subject, identity: &Identity) -> bool {
    match subject {
        Subject::Group(group) => identity.groups.iter().any(|g| g == group),
        Subject::User(sub) => identity.kind == IdentityKind::Sso && identity.user_sub == *sub,
    }
}

/// Merge two `Constraints` most-restrictively. Pure — same inputs, same
/// output — so property tests can hammer it freely.
///
/// Rule per spec 06: lowest `row_limit` wins, lowest `statement_timeout_ms`
/// wins, `require_reason: true` always wins, and each distinct reason pattern
/// must match. `None` on either side means
/// "no constraint from this side" — the other side's value carries through.
pub fn merge(a: &Constraints, b: &Constraints) -> Constraints {
    Constraints {
        require_reason: a.require_reason || b.require_reason,
        row_limit: min_option(a.row_limit, b.row_limit),
        statement_timeout_ms: min_option(a.statement_timeout_ms, b.statement_timeout_ms),
        reason_patterns: a.reason_patterns.union(&b.reason_patterns),
    }
}

fn merge_all<'a>(constraints: impl IntoIterator<Item = &'a Constraints>) -> Option<Constraints> {
    let mut merged = Constraints::default();
    let mut matched = false;
    merged.reason_patterns =
        crate::config::schema::ReasonPatterns::union_all(constraints.into_iter().map(|c| {
            matched = true;
            merged.require_reason |= c.require_reason;
            merged.row_limit = min_option(merged.row_limit, c.row_limit);
            merged.statement_timeout_ms =
                min_option(merged.statement_timeout_ms, c.statement_timeout_ms);
            &c.reason_patterns
        }));
    matched.then_some(merged)
}

fn min_option<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}
