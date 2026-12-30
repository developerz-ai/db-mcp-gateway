//! What a caller's `cluster_read`, `cluster_act` and `mint` grants allow, as
//! `list_servers`, `whoami` and `tools/list` show it: one entry per grant, so a
//! namespace list reads as the operator wrote it, and only tools this caller
//! could get an answer from. Discovery only; a call is judged by `authz` alone.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Utc;
use serde::Serialize;

use crate::auth::{Identity, IdentityKind};
use crate::authz::live_grants;
use crate::config::{Action, ConfigFile, Grant, GrantScope, Server};
use crate::mcp::protocol::{
    JOB_RUN_TOOL, LOGS_QUERY_TOOL, METRICS_QUERY_TOOL, MINT_KUBE_TOKEN_TOOL,
};

use super::cluster::{ACT_TOOLS, MINT_TOOLS, READ_TOOLS};

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Capability {
    pub server: String,
    pub action: &'static str,
    /// As granted: `cluster_wide`, or the namespaces.
    pub scope: GrantScope,
    pub tools: Vec<&'static str>,
    pub require_reason: bool,
}

pub(super) fn capabilities(identity: &Identity, config: &ConfigFile) -> Vec<Capability> {
    config
        .servers
        .iter()
        .flat_map(|server| capabilities_on(identity, config, server))
        .collect()
}

/// Reachable scopes with the constraints a call there actually enforces.
pub(super) fn reason_demands(identity: &Identity, config: &ConfigFile) -> Vec<Capability> {
    let mut indexed = BTreeMap::<_, ScopeReasons<'_>>::new();
    for held in live_grants(identity, &config.permissions, &[], Utc::now()) {
        let grant = held.grant;
        if !grant.action.is_named_only() || grant.server == "*" {
            continue;
        }
        let reasons = indexed
            .entry((grant.server.as_str(), grant.action.as_str()))
            .or_default();
        let needed = grant.constraints.requires_reason();
        match &grant.scope {
            Some(GrantScope::ClusterWide) => {
                *reasons.wide.get_or_insert(false) |= needed;
            }
            Some(GrantScope::Namespaces(names)) => {
                for name in names {
                    if name != crate::authz::CLUSTER_WIDE_TARGET {
                        *reasons.namespaces.entry(name).or_default() |= needed;
                    }
                }
            }
            None => {}
        }
    }
    let mut views = Vec::new();
    for server in &config.servers {
        let allowlists = AllowlistNamespaces::new(server);
        for action in [Action::ClusterRead, Action::ClusterAct, Action::Mint] {
            let Some(mut reasons) = indexed.remove(&(server.name.as_str(), action.as_str())) else {
                continue;
            };
            if reasons.wide.is_some() {
                // A wide grant also reaches allowlisted tools, but only in
                // their configured namespaces, where narrower grants merge.
                for name in allowlists.jobs.iter().chain(&allowlists.tokens) {
                    reasons.namespaces.entry(name).or_default();
                }
            }
            let wide = reasons.wide;
            let scopes = wide
                .map(|needed| (crate::authz::CLUSTER_WIDE_TARGET, needed))
                .into_iter()
                .chain(
                    reasons
                        .namespaces
                        .into_iter()
                        .map(|(name, needed)| (name, needed || wide.unwrap_or(false))),
                );
            for (namespace, needed) in scopes {
                let mut scoped = Grant::new(&server.name, "", action, Default::default());
                scoped.constraints.require_reason = needed;
                scoped.scope = Some(if namespace == crate::authz::CLUSTER_WIDE_TARGET {
                    GrantScope::ClusterWide
                } else {
                    GrantScope::Namespaces(vec![namespace.to_owned()])
                });
                let Some(mut view) = capability(identity, server, &scoped, &allowlists) else {
                    continue;
                };
                if namespace == crate::authz::CLUSTER_WIDE_TARGET {
                    // Allowlisted tools only run in their configured namespaces.
                    view.tools
                        .retain(|tool| ![JOB_RUN_TOOL, MINT_KUBE_TOKEN_TOOL].contains(tool));
                }
                views.push(view);
            }
        }
    }
    views
}

/// Reason requirements merge by OR, independently of the other constraints.
/// Index each live grant once, then visit each reachable scope once.
#[derive(Default)]
struct ScopeReasons<'a> {
    wide: Option<bool>,
    namespaces: BTreeMap<&'a str, bool>,
}

#[derive(Default)]
struct AllowlistNamespaces<'a> {
    jobs: BTreeSet<&'a str>,
    tokens: BTreeSet<&'a str>,
}

impl<'a> AllowlistNamespaces<'a> {
    fn new(server: &'a Server) -> Self {
        let Some(target) = &server.kubernetes else {
            return Self::default();
        };
        Self {
            jobs: target
                .job_run
                .iter()
                .map(|job| job.namespace.as_str())
                .collect(),
            tokens: target
                .mint_service_accounts
                .iter()
                .map(|sa| sa.namespace.as_str())
                .collect(),
        }
    }

    fn reaches(scope: &GrantScope, namespaces: &BTreeSet<&str>) -> bool {
        match scope {
            GrantScope::ClusterWide => !namespaces.is_empty(),
            GrantScope::Namespaces(names) => names.iter().any(|name| {
                name != crate::authz::CLUSTER_WIDE_TARGET && namespaces.contains(name.as_str())
            }),
        }
    }
}

pub(super) fn capabilities_on(
    identity: &Identity,
    config: &ConfigFile,
    server: &Server,
) -> Vec<Capability> {
    capabilities_on_with(identity, config, server, false)
}

pub(super) fn capabilities_on_with(
    identity: &Identity,
    config: &ConfigFile,
    server: &Server,
    capture: bool,
) -> Vec<Capability> {
    use super::audit_dispatch::decision;
    let allowlists = AllowlistNamespaces::new(server);
    live_grants(identity, &config.permissions, &[], Utc::now())
        .filter(|held| held.grant.action.is_named_only() && held.grant.server == server.name)
        .filter_map(|held| {
            let view = capability(identity, server, held.grant, &allowlists)?;
            if capture {
                decision::contribute(decision::reference(config, &[], held));
            }
            Some(view)
        })
        .collect()
}

fn capability(
    identity: &Identity,
    server: &Server,
    grant: &Grant,
    allowlists: &AllowlistNamespaces<'_>,
) -> Option<Capability> {
    let (scope, target) = (grant.scope.as_ref()?, server.kubernetes.as_ref()?);
    let tools: &[&'static str] = match grant.action {
        Action::ClusterRead => &READ_TOOLS,
        // These need a run id, which only a service account can claim.
        _ if identity.kind != IdentityKind::Service => return None,
        Action::ClusterAct => &ACT_TOOLS,
        _ => &MINT_TOOLS,
    };
    let offered = |tool: &&'static str| match *tool {
        LOGS_QUERY_TOOL => target.loki_url.is_some(),
        METRICS_QUERY_TOOL => target.prometheus_url.is_some(),
        JOB_RUN_TOOL => AllowlistNamespaces::reaches(scope, &allowlists.jobs),
        MINT_KUBE_TOKEN_TOOL => AllowlistNamespaces::reaches(scope, &allowlists.tokens),
        _ => true,
    };
    Some(Capability {
        server: server.name.clone(),
        action: grant.action.as_str(),
        scope: scope.clone(),
        tools: tools.iter().copied().filter(offered).collect(),
        // An act needs one whatever the grant says.
        require_reason: grant.constraints.requires_reason() || grant.action == Action::ClusterAct,
    })
}
