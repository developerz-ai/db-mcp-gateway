//! Which `tools/list` the caller is answered (spec 03 §Handshake and tool
//! metadata): the read-only hints when none of its grants lets a write land
//! on a configured database, today's mutating ones otherwise.
//!
//! Hints, never authz. Nothing here is consulted when a call runs, and every
//! doubt resolves to the mutating list: a client that gates on the hints may
//! then ask once too often, never once too few.

use std::time::Duration;

use uuid::Uuid;

use crate::auth::Identity;
use crate::authz::PermissionsCache;
use crate::config::{ConfigFile, Grant};
use crate::mcp::protocol::{READ_ONLY_TOOLS_LIST, TOOLS_LIST, ToolsListResult};

use super::list_databases::database_view;

/// How long a list waits for the caller's DB grants. Shorter than the state
/// pool's own acquire timeout: a hung store costs a precise hint, not the
/// client's handshake.
const GRANTS_WAIT: Duration = Duration::from_secs(2);

/// The `tools/list` payload for `identity`. Infallible: grants that cannot be
/// read, or no identity at all, get [`TOOLS_LIST`].
pub async fn advertised(
    identity: Option<&Identity>,
    config: &ConfigFile,
    permissions_cache: &PermissionsCache,
    request_id: Uuid,
) -> &'static ToolsListResult {
    let Some(identity) = identity else {
        return &TOOLS_LIST;
    };
    match tokio::time::timeout(GRANTS_WAIT, permissions_cache.get_for(identity)).await {
        Ok(Ok(db_grants)) => list_for(identity, config, &db_grants),
        Ok(Err(err)) => {
            tracing::warn!(%err, %request_id, "tools/list: grants unreadable; hints stay mutating");
            &TOOLS_LIST
        }
        Err(_) => {
            tracing::warn!(%request_id, "tools/list: grants load timed out; hints stay mutating");
            &TOOLS_LIST
        }
    }
}

fn list_for(
    identity: &Identity,
    config: &ConfigFile,
    db_grants: &[Grant],
) -> &'static ToolsListResult {
    if writes_anywhere(identity, config, db_grants) {
        &TOOLS_LIST
    } else {
        &READ_ONLY_TOOLS_LIST
    }
}

/// Whether `list_databases` / `whoami` would report `writes: true` for any
/// configured database. Read off that view rather than re-derived, so the
/// hints cannot disagree with what those tools tell the same caller.
///
/// It answers for target databases. A fenced write under a `query_write`
/// grant on a database without a `write_role` is refused, yet may record its
/// epoch in the state DB first; spec 03 states that exception.
fn writes_anywhere(identity: &Identity, config: &ConfigFile, db_grants: &[Grant]) -> bool {
    config.servers.iter().any(|server| {
        server.databases.iter().any(|database| {
            database_view(identity, config, db_grants, server, database)
                .is_some_and(|view| view.writes)
        })
    })
}

#[cfg(test)]
#[path = "advertised_tests.rs"]
mod tests;
