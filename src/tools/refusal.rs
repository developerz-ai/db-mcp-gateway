//! What a caller is told about a target it cannot use, and where to go
//! instead. An unknown server and one the caller holds nothing on must read
//! the same, so everything here is built from what the caller's own grants
//! already show it (`list_servers`), never from the name it asked for.

use crate::auth::Identity;
use crate::authz;
use crate::config::{ConfigFile, Grant, GrantScope, Server, ServerKind};

use super::audit_dispatch::{Outcome, OutcomeCode, Reply, error_outcome};
use super::capabilities::{Capability, capabilities_on};
use super::db_type_label;
use super::list_databases::{SafeDatabaseView, database_view, visible_databases};

/// Names one list in a hint holds: enough for a real grant set, short enough
/// to read.
const MAX_NAMES: usize = 12;

/// The target a tool was called on. No `database` for a server-wide question.
#[derive(Debug, Clone, Copy)]
pub(super) struct Asked<'a> {
    pub tool: &'static str,
    pub server: &'a str,
    pub database: Option<&'a str>,
}

/// The refusal for a target `authz` did not allow `asked.tool` on.
pub(super) fn refuse(
    identity: &Identity,
    config: &ConfigFile,
    db_grants: &[Grant],
    asked: Asked<'_>,
) -> Outcome {
    let visible = visible_servers(identity, config, db_grants).find(|s| s.name == asked.server);
    if let Some(server) = visible {
        if server.kind == ServerKind::Kubernetes {
            return not_a_database(identity, config, db_grants, server, asked.tool);
        }
        let held = server
            .databases
            .iter()
            .find(|db| Some(db.name.as_str()) == asked.database)
            .and_then(|db| database_view(identity, config, db_grants, server, db));
        if let Some(held) = held {
            return not_covered(&held, asked.tool);
        }
    }
    let message = match asked.database {
        Some(_) => "no grants for this server/database",
        None => "no grants for this server",
    };
    let databases = databases_in_reach(identity, config, db_grants);
    directed(OutcomeCode::Forbidden, message, databases)
}

/// The servers `list_servers` shows this caller.
fn visible_servers<'a>(
    identity: &'a Identity,
    config: &'a ConfigFile,
    db_grants: &'a [Grant],
) -> impl Iterator<Item = &'a Server> {
    config.servers.iter().filter(move |server| {
        authz::can_see_server_effective(identity, server, &config.permissions, db_grants)
    })
}

fn not_a_database(
    identity: &Identity,
    config: &ConfigFile,
    db_grants: &[Grant],
    server: &Server,
    tool: &str,
) -> Outcome {
    let message = format!(
        "`{}` is a kubernetes cluster and holds no database; {tool} is for database servers",
        server.name
    );
    let here: Vec<String> = capabilities_on(identity, config, server)
        .iter()
        .filter(|held| !held.tools.is_empty())
        .map(cluster_use)
        .collect();
    let mut hint = String::new();
    if !here.is_empty() {
        hint = format!("on this cluster use {}; ", here.join("; "));
    }
    hint.push_str(&databases_in_reach(identity, config, db_grants));
    directed(OutcomeCode::UnsupportedBackend, &message, hint)
}

/// `k8s_get, k8s_logs with namespace web or api`.
fn cluster_use(held: &Capability) -> String {
    let tools = held.tools.join(", ");
    match &held.scope {
        GrantScope::ClusterWide => format!("{tools} (any namespace)"),
        GrantScope::Namespaces(names) => {
            format!("{tools} (namespace {})", some_of(names.iter(), " or "))
        }
    }
}

/// The caller holds something on the database, only not what `tool` needs.
fn not_covered(held: &SafeDatabaseView, tool: &str) -> Outcome {
    let message = format!("your grants on this database do not cover {tool}");
    let actions = held.actions.join(", ");
    let hint = if held.tools.is_empty() {
        format!("you hold {actions} here, which unlocks no tool on this server's kind")
    } else {
        format!(
            "you hold {actions} here: use {}, or ask the gateway operator for the grant",
            held.tools.join(", ")
        )
    };
    directed(OutcomeCode::Forbidden, &message, hint)
}

/// Every server the caller sees with its databases, as one line.
fn databases_in_reach(identity: &Identity, config: &ConfigFile, db_grants: &[Grant]) -> String {
    let servers: Vec<String> = visible_servers(identity, config, db_grants)
        .map(|server| {
            let kind = db_type_label(server.kind);
            let databases = visible_databases(identity, config, db_grants, server);
            if databases.is_empty() {
                return format!("{} ({kind})", server.name);
            }
            let names = some_of(databases.iter().map(|db| &db.name), ", ");
            format!("{} ({kind}: {names})", server.name)
        })
        .collect();
    if servers.is_empty() {
        return "your grants reach no server, so list_servers / list_databases are empty; \
                whoami shows your groups, and the gateway operator grants access"
            .to_owned();
    }
    format!(
        "the servers and databases you can use: {}; list_servers / list_databases say what \
         each allows",
        some_of(servers.iter(), ", ")
    )
}

/// The first [`MAX_NAMES`] of `names`, and how many were left out.
fn some_of<'a>(names: impl ExactSizeIterator<Item = &'a String>, separator: &str) -> String {
    let more = names.len().saturating_sub(MAX_NAMES);
    let shown: Vec<&str> = names.take(MAX_NAMES).map(String::as_str).collect();
    let mut text = shown.join(separator);
    if more > 0 {
        text.push_str(&format!(" and {more} more"));
    }
    text
}

fn directed(code: OutcomeCode, message: &str, hint: String) -> Outcome {
    let mut outcome = error_outcome(code, message);
    outcome.reply = Reply::Directed(hint);
    outcome
}

#[cfg(test)]
#[path = "refusal_tests.rs"]
mod tests;
