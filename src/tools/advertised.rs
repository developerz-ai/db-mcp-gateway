//! Which `tools/list` the caller is answered (spec 03 §Handshake and tool
//! metadata): the read-only hints for a caller that certainly cannot write to
//! any configured database, the mutating ones for everyone else.
//!
//! Certain means known without a lookup. A service account's authority is its
//! YAML group (spec 14); a person's is too when the config names no permissions
//! store; and nobody writes where no database accepts writes. Any other person
//! may hold DB grants: reading those here would be a permissions-store call
//! with no audit row, so the list stays cautious instead. Hints, never authz:
//! nothing here is consulted when a call runs.

use crate::auth::{Identity, IdentityKind};
use crate::config::{ConfigFile, PermissionsStoreDriver};
use crate::mcp::protocol::{
    CLUSTER_TOOLS_LIST, READ_ONLY_TOOLS_LIST, TOOLS_LIST, Tool, ToolsListResult, ToolsListView,
};

use super::capabilities::capabilities;
use super::list_databases::{accepts_writes, can_write};

/// What `identity` is answered: [`advertised`], then the cluster and minting
/// tools its YAML grants unlock. Those grants live nowhere else, so this is
/// exact for an SSO caller too. A caller without one gets the very list it
/// got before those tools existed.
pub fn advertised_extra(identity: Option<&Identity>, config: &ConfigFile) -> ToolsListView {
    let mut tools: Vec<_> = advertised(identity, config).tools.iter().collect();
    let held = identity.map(|caller| capabilities(caller, config));
    let held = held.unwrap_or_default();
    let holds = |tool: &&Tool| held.iter().any(|held| held.tools.contains(&tool.name));
    tools.extend(CLUSTER_TOOLS_LIST.tools.iter().filter(holds));
    ToolsListView { tools }
}

/// The database tools' part of `tools/list` for `identity`. Pure: no I/O, so it cannot fail
/// or wait.
pub fn advertised(identity: Option<&Identity>, config: &ConfigFile) -> &'static ToolsListResult {
    match identity {
        Some(caller) if !may_write_somewhere(caller, config) => &READ_ONLY_TOOLS_LIST,
        _ => &TOOLS_LIST,
    }
}

/// `false` only when `list_databases` / `whoami` would report `writes: false`
/// to this caller for every configured database, whatever a permissions store
/// may hold.
fn may_write_somewhere(caller: &Identity, config: &ConfigFile) -> bool {
    let yaml_is_everything = caller.kind == IdentityKind::Service
        || config.permissions_store_driver() == PermissionsStoreDriver::YamlOnly;
    config.servers.iter().any(|server| {
        server.databases.iter().any(|database| {
            if yaml_is_everything {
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
