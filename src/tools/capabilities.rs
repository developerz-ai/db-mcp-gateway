//! What a caller's `cluster_read`, `cluster_act` and `mint` grants allow, as
//! `list_servers`, `whoami` and `tools/list` show it: one entry per grant, so a
//! namespace list reads as the operator wrote it, and only tools this caller
//! could get an answer from. Discovery only; a call is judged by `authz` alone.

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
    live_grants(identity, &config.permissions, &[], Utc::now())
        .filter(|held| held.grant.action.is_named_only() && held.grant.server == server.name)
        .filter_map(|held| {
            let view = capability(identity, server, held.grant)?;
            if capture {
                decision::contribute(decision::reference(config, &[], held));
            }
            Some(view)
        })
        .collect()
}

fn capability(identity: &Identity, server: &Server, grant: &Grant) -> Option<Capability> {
    let (scope, target) = (grant.scope.as_ref()?, server.kubernetes.as_ref()?);
    let tools: &[&'static str] = match grant.action {
        Action::ClusterRead => &READ_TOOLS,
        // These need a run id, which only a service account can claim.
        _ if identity.kind != IdentityKind::Service => return None,
        Action::ClusterAct => &ACT_TOOLS,
        _ => &MINT_TOOLS,
    };
    let within = |namespace: &String| scope.covers_namespace(namespace);
    let offered = |tool: &&'static str| match *tool {
        LOGS_QUERY_TOOL => target.loki_url.is_some(),
        METRICS_QUERY_TOOL => target.prometheus_url.is_some(),
        JOB_RUN_TOOL => target.job_run.iter().any(|job| within(&job.namespace)),
        MINT_KUBE_TOKEN_TOOL => {
            let accounts = &target.mint_service_accounts;
            accounts.iter().any(|sa| within(&sa.namespace))
        }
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
