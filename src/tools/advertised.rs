//! Which `tools/list` the caller is answered (spec 03 §Handshake and tool
//! metadata): the read-only hints for a caller that certainly cannot write to
//! any configured database, the mutating ones for everyone else; and a
//! `reason` that is required where every grant certainly demands one.
//!
//! Certain means known without a lookup. A service account's authority is its
//! YAML group (spec 14); a person's is too when the config names no permissions
//! store; and nobody writes where no database accepts writes. Any other person
//! may hold DB grants: reading those here would be a permissions-store call
//! with no audit row, so the list stays cautious instead. Hints, never authz:
//! nothing here is consulted when a call runs.

use std::collections::HashMap;

use crate::auth::{Identity, IdentityKind};
use crate::authz::effective::held_actions;
use crate::config::{Action, ConfigFile, GrantScope, PermissionsStoreDriver};
use crate::mcp::protocol::{
    CLUSTER_TOOLS_LIST, ListedTool, NAMESPACED_CLUSTER_TOOLS_LIST, READ_ONLY_TOOLS_LIST,
    ReasonRule, TOOLS_LIST, Tool, ToolsListResult, ToolsListView,
};

use super::ADVANCE_FENCE;
use super::capabilities::{Capability, capabilities, reason_demands};
use super::list_databases::{accepts_writes, can_write, tools_for};
use super::refusal::first_of;

/// Servers one `reason` description names. It is in every tool's entry, and
/// the list is in the agent's context for a whole session.
const SERVERS_NAMED: usize = 5;

/// What `identity` is answered: [`advertised`], then the cluster and minting
/// tools its YAML grants unlock. Those grants live nowhere else, so this is
/// exact for an SSO caller too. A caller without one gets the very list it
/// got before those tools existed.
pub fn advertised_extra(identity: Option<&Identity>, config: &ConfigFile) -> ToolsListView {
    let held = identity.map(|caller| capabilities(caller, config));
    let held = held.unwrap_or_default();
    let demands = identity.map(|caller| demands(caller, config));
    let demands = demands.unwrap_or_default();
    let listed = |tool: &'static Tool| {
        let rule = demands
            .get(tool.name)
            .map_or(ReasonRule::AsListed, Demand::rule);
        ListedTool::new(tool, rule)
    };
    let holds = |tool: &&Tool| held.iter().any(|held| held.tools.contains(&tool.name));
    let cluster_tools = cluster_list(&held).tools.iter().filter(holds);
    let tools = advertised(identity, config).tools.iter();
    ToolsListView {
        tools: tools.chain(cluster_tools).map(listed).collect(),
    }
}

/// The database tools' part of `tools/list` for `identity`. Pure: no I/O, so it cannot fail
/// or wait.
pub fn advertised(identity: Option<&Identity>, config: &ConfigFile) -> &'static ToolsListResult {
    match identity {
        Some(caller) if !may_write_somewhere(caller, config) => &READ_ONLY_TOOLS_LIST,
        _ => &TOOLS_LIST,
    }
}

/// The cluster tools as `held` allows them: `namespace` may be left out only
/// by a caller with a `cluster_wide` read grant somewhere.
fn cluster_list(held: &[Capability]) -> &'static ToolsListResult {
    let spans_a_cluster = held.iter().any(|held| {
        held.action == Action::ClusterRead.as_str() && held.scope == GrantScope::ClusterWide
    });
    if spans_a_cluster {
        &CLUSTER_TOOLS_LIST
    } else {
        &NAMESPACED_CLUSTER_TOOLS_LIST
    }
}

/// Where one tool answers the caller, by whether it needs a `reason` there.
#[derive(Debug, Default)]
struct Demand<'a> {
    /// The servers it needs one on, each once.
    needed_on: Vec<&'a str>,
    /// It runs somewhere without.
    waived: bool,
}

impl Demand<'_> {
    fn rule(&self) -> ReasonRule {
        if self.needed_on.is_empty() {
            ReasonRule::AsListed
        } else if self.waived {
            let servers = self.needed_on.iter().copied();
            ReasonRule::On(first_of(SERVERS_NAMED, servers, ", "))
        } else {
            ReasonRule::Always
        }
    }
}

/// The [`Demand`] of every tool whose grants are certain: the cluster and
/// minting tools always, the database tools when the YAML is everything.
fn demands<'a>(caller: &Identity, config: &'a ConfigFile) -> HashMap<&'static str, Demand<'a>> {
    let mut demands: HashMap<&'static str, Demand<'a>> = HashMap::new();
    let mut note = |tools: &[&'static str], server: &'a str, needed: bool| {
        for tool in tools {
            let demand = demands.entry(tool).or_default();
            demand.waived |= !needed;
            if needed && !demand.needed_on.contains(&server) {
                demand.needed_on.push(server);
            }
        }
    };
    for held in reason_demands(caller, config) {
        if let Some(server) = config
            .servers
            .iter()
            .find(|server| server.name == held.server)
        {
            note(&held.tools, &server.name, held.require_reason);
        }
    }
    if !yaml_is_everything(caller, config) {
        return demands;
    }
    for server in &config.servers {
        for database in &server.databases {
            let target = (server.name.as_str(), database.name.as_str());
            for held in held_actions(caller, target.0, target.1, &config.permissions, &[]) {
                let tools: &[&'static str] = match held.action {
                    Action::QueryWrite if accepts_writes(server, database) => &[ADVANCE_FENCE],
                    action => tools_for(server.kind, action),
                };
                note(tools, target.0, held.constraints.requires_reason());
            }
        }
    }
    demands
}

/// Whether the config holds every grant `caller` can have on a database.
fn yaml_is_everything(caller: &Identity, config: &ConfigFile) -> bool {
    caller.kind == IdentityKind::Service
        || config.permissions_store_driver() == PermissionsStoreDriver::YamlOnly
}

/// `false` only when `list_databases` / `whoami` would report `writes: false`
/// to this caller for every configured database, whatever a permissions store
/// may hold.
fn may_write_somewhere(caller: &Identity, config: &ConfigFile) -> bool {
    let certain = yaml_is_everything(caller, config);
    config.servers.iter().any(|server| {
        server.databases.iter().any(|database| {
            if certain {
                can_write(caller, config, &[], server, database)
            } else {
                accepts_writes(server, database)
            }
        })
    })
}

#[cfg(test)]
#[path = "advertised_tests.rs"]
mod tests;
