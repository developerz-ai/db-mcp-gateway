//! May the caller do this here: the grant, then the run and the reason its
//! action demands.
//!
//! A refusal says what the caller's own grants reach, so the next call can be
//! right. It is built from `tools::capabilities`, which `list_servers` and
//! `whoami` show the same caller, and from nothing else: an unknown server, a
//! server that is no cluster and one the caller holds nothing on answer alike,
//! and nothing tells whether a namespace exists.

use std::collections::HashSet;

use crate::auth::Identity;
use crate::authz::{self, CLUSTER_WIDE_TARGET, Decision};
use crate::config::{Action, ConfigFile, Constraints, GrantScope, KubernetesTarget, Server};
use crate::tools::audit_dispatch::OutcomeCode;
use crate::tools::audit_dispatch::decision;
use crate::tools::capabilities::{Capability, capabilities};
use crate::tools::target::{ensure_reason, run_scope};

use super::call::{Call, Refused};
use super::failure::refused;

/// Names one refusal lists; `list_servers` has them all.
const NAMES_MAX: usize = 20;

const HINT_NO_GRANT: &str =
    "see `capabilities` in list_servers for the clusters, namespaces and tools you can use";
const HINT_NAMESPACE: &str = "call again with one of those namespaces; list_servers shows them too";

/// Why a call is about the whole cluster, and what to do for a caller whose
/// grant is on namespaces.
#[derive(Debug)]
pub(super) struct Whole {
    why: &'static str,
    hint: &'static str,
}

pub(super) const EVERY_NAMESPACE: Whole = Whole {
    why: "a call without a `namespace` spans the whole cluster",
    hint: "call again with `namespace` set to one your grant covers, once for each you need",
};
pub(super) const NO_NAMESPACE: Whole = Whole {
    why: "this kind belongs to no namespace",
    hint: "a namespace does not help here: do without this kind, or ask the operator for the grant",
};
pub(super) const FREE_QUERY: Whole = Whole {
    why: "free `query` text cannot be held to a namespace",
    hint: "drop `query` and pass `namespace` with the query's parts; the gateway writes the query",
};

/// What a call is about: one namespace, or the whole cluster.
#[derive(Debug, Clone, Copy)]
pub(super) enum Reach {
    Namespace,
    Cluster(&'static Whole),
}

/// A cluster the caller may use this way, with the merged constraints.
#[derive(Debug)]
pub(super) struct Cluster<'a> {
    pub server: &'a Server,
    pub target: &'a KubernetesTarget,
    pub constraints: Constraints,
    pub authorization: decision::Decision,
}

impl<'a> Call<'a> {
    /// `cluster_read` on `namespace`, or, without one, on the whole cluster
    /// for the reason `whole` gives.
    pub fn read(
        &self,
        server: &str,
        namespace: Option<&str>,
        whole: &'static Whole,
    ) -> Result<Cluster<'a>, Refused> {
        let (scope, reach) = match namespace {
            Some(namespace) => (namespace, Reach::Namespace),
            None => (CLUSTER_WIDE_TARGET, Reach::Cluster(whole)),
        };
        let cluster = self.authorize(Action::ClusterRead, server, scope, reach)?;
        ensure_reason(&cluster.constraints, self.header.reason)?;
        Ok(cluster)
    }

    /// `cluster_act` on `namespace`: also a run to attribute it to, and a
    /// reason whatever the grant says.
    pub fn act(&self, server: &str, namespace: &str) -> Result<Cluster<'a>, Refused> {
        let cluster = self.authorize(Action::ClusterAct, server, namespace, Reach::Namespace)?;
        self.needs_run()?;
        let always = Constraints {
            require_reason: true,
            ..cluster.constraints.clone()
        };
        ensure_reason(&always, self.header.reason)?;
        Ok(cluster)
    }

    /// `mint` on `namespace`, under a run.
    pub fn mint(&self, server: &str, namespace: &str) -> Result<Cluster<'a>, Refused> {
        let cluster = self.authorize(Action::Mint, server, namespace, Reach::Namespace)?;
        self.needs_run()?;
        ensure_reason(&cluster.constraints, self.header.reason)?;
        Ok(cluster)
    }

    /// An act or a mint must claim its run (spec 14 §Upstream attribution):
    /// without one it could not be traced.
    fn needs_run(&self) -> Result<(), Refused> {
        match run_scope(self.ctx) {
            Some(_) => Ok(()),
            None => Err(self.invalid(
                "this tool needs a service-account call that carries the `x-dbmcp-run-id` header",
            )),
        }
    }

    /// The cluster `server`, when the caller holds `action` there for `scope`.
    fn authorize(
        &self,
        action: Action,
        server: &str,
        scope: &str,
        reach: Reach,
    ) -> Result<Cluster<'a>, Refused> {
        let (config, identity) = (self.ctx.config, self.ctx.identity);
        let found = config.servers.iter().find(|s| s.name == server);
        let mut references = Vec::new();
        if let Some((server, target)) = found.and_then(|s| Some((s, s.kubernetes.as_ref()?)))
            && let Decision::Allow { constraints } = authz::decide(
                authz::matching_grants(
                    identity,
                    action,
                    (&server.name, scope),
                    &config.permissions,
                    &[],
                    chrono::Utc::now(),
                )
                .inspect(|grant| references.extend(decision::reference(config, &[], *grant))),
            )
        {
            return Ok(Cluster {
                server,
                target,
                constraints,
                authorization: decision::evaluated(config, references),
            });
        }
        let (message, hint) = denial(identity, config, action, server, reach);
        Err(refused(OutcomeCode::Forbidden, &message, hint))
    }
}

/// Why `action` is refused on `server`, and the next step.
fn denial(
    identity: &Identity,
    config: &ConfigFile,
    action: Action,
    server: &str,
    reach: Reach,
) -> (String, &'static str) {
    let action = action.as_str();
    let held: Vec<Capability> = capabilities(identity, config)
        .into_iter()
        .filter(|held| held.action == action)
        .collect();
    let here = held.iter().filter(|held| held.server == server);
    let covered = listed(here.flat_map(|held| match &held.scope {
        GrantScope::Namespaces(names) => names.as_slice(),
        // Would have been allowed.
        GrantScope::ClusterWide => &[],
    }));
    if let Some(covered) = covered {
        return match reach {
            Reach::Namespace => (
                format!(
                    "no {action} grant on that namespace; on this server yours covers: {covered}"
                ),
                HINT_NAMESPACE,
            ),
            Reach::Cluster(whole) => (
                format!(
                    "{}, which needs a cluster_wide {action} grant; on this server yours covers \
                     the namespaces: {covered}",
                    whole.why
                ),
                whole.hint,
            ),
        };
    }
    let message = match listed(held.iter().map(|held| &held.server)) {
        Some(servers) => format!("no {action} grant on this server; you hold one on: {servers}"),
        None => format!("no {action} grant on this server and namespace"),
    };
    (message, HINT_NO_GRANT)
}

/// `names` once each, as many as a message holds; `None` without any.
pub(super) fn listed<'n>(names: impl Iterator<Item = &'n String>) -> Option<String> {
    let (mut seen, mut shown) = (HashSet::new(), Vec::new());
    for name in names {
        if seen.insert(name.as_str()) && shown.len() < NAMES_MAX {
            shown.push(name.as_str());
        }
    }
    let more = seen.len() - shown.len();
    let names = shown.join(", ");
    match (shown.is_empty(), more) {
        (true, _) => None,
        (false, 0) => Some(names),
        (false, more) => Some(format!("{names} and {more} more")),
    }
}

#[cfg(test)]
#[path = "grant_tests.rs"]
mod tests;
