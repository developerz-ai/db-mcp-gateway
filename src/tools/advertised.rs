//! Which `tools/list` the caller is answered (spec 03 §Handshake and tool
//! metadata): the read-only hints for a service account that cannot write to
//! any configured database, the mutating ones for everyone else.
//!
//! Service accounts only, because theirs is the one authority known without a
//! lookup: exactly their YAML group (spec 14). An SSO caller may also hold DB
//! grants; reading those here would be a permissions-store call with no audit
//! row, so the list stays cautious instead. Hints, never authz: nothing here
//! is consulted when a call runs.

use crate::auth::{Identity, IdentityKind};
use crate::config::ConfigFile;
use crate::mcp::protocol::{
    CLUSTER_TOOLS_LIST, READ_ONLY_TOOLS_LIST, TOOLS_LIST, Tool, ToolsListResult, ToolsListView,
};

use super::capabilities::capabilities;
use super::list_databases::can_write;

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
        Some(caller)
            if caller.kind == IdentityKind::Service && !writes_anywhere(caller, config) =>
        {
            &READ_ONLY_TOOLS_LIST
        }
        _ => &TOOLS_LIST,
    }
}

/// Whether `list_databases` / `whoami` would report `writes: true` to this
/// service account for any configured database. Its DB grants are inert, so
/// the YAML ones are all of them.
fn writes_anywhere(caller: &Identity, config: &ConfigFile) -> bool {
    config.servers.iter().any(|server| {
        server
            .databases
            .iter()
            .any(|database| can_write(caller, config, &[], server, database))
    })
}

#[cfg(test)]
#[path = "advertised_tests.rs"]
mod tests;
