//! What a caller's `cluster_read`, `cluster_act` and `mint` grants allow, as
//! `list_servers` and `whoami` show it: one entry per grant, so a namespace
//! list reads as the operator wrote it. Discovery only; a call is judged by
//! `authz` alone.

use serde::Serialize;

use crate::auth::Identity;
use crate::authz::subject_matches;
use crate::config::{Action, ConfigFile, Grant, GrantScope, Server};
use crate::mcp::protocol::{MINT_KUBE_TOKEN_TOOL, MINT_SECRET_TOOL};

use super::cluster::{ACT_TOOLS, READ_TOOLS};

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
    config
        .permissions
        .iter()
        .filter(|permission| subject_matches(&permission.subject, identity))
        .flat_map(|permission| &permission.grants)
        .filter(|grant| grant.action.is_named_only() && grant.server == server.name)
        .filter_map(|grant| capability(server, grant))
        .collect()
}

fn capability(server: &Server, grant: &Grant) -> Option<Capability> {
    let tools = match grant.action {
        Action::ClusterRead => READ_TOOLS.to_vec(),
        Action::ClusterAct => ACT_TOOLS.to_vec(),
        _ => vec![MINT_KUBE_TOKEN_TOOL, MINT_SECRET_TOOL],
    };
    Some(Capability {
        server: server.name.clone(),
        action: grant.action.as_str(),
        scope: grant.scope.clone()?,
        tools,
        // An act needs one whatever the grant says.
        require_reason: grant.constraints.require_reason || grant.action == Action::ClusterAct,
    })
}
