//! What a caller is told about a target it cannot use, and where to go
//! instead. An unknown server and one the caller holds nothing on must read
//! the same, so everything here is built from what the caller's own grants
//! already show it (`whoami`), never from the name it asked for.

use crate::auth::Identity;
use crate::authz;
use crate::config::{ConfigFile, Grant, GrantScope, Server, ServerKind};

use super::audit_dispatch::{Outcome, OutcomeCode, Reply, error_outcome};
use super::capabilities::{Capability, capabilities_on};
use super::db_type_label;
use super::list_databases::{SafeDatabaseView, database_view};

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
        let mut held = held_on(identity, config, db_grants, server);
        held.retain(|view| asked.database.is_none_or(|name| name == view.name));
        if !held.is_empty() {
            return not_covered(&held, asked);
        }
        if asked.database.is_none() {
            let elsewhere = databases_in_reach(identity, config, db_grants);
            let message = "this server has no database configured";
            return directed(OutcomeCode::Forbidden, message, elsewhere);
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

/// `server`'s databases the caller holds any grant on. `list_databases` shows
/// fewer: not one that is open to `history_read` alone.
fn held_on(
    identity: &Identity,
    config: &ConfigFile,
    db_grants: &[Grant],
    server: &Server,
) -> Vec<SafeDatabaseView> {
    let databases = server.databases.iter();
    databases
        .filter_map(|db| database_view(identity, config, db_grants, server, db))
        .collect()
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
        hint = format!("on this cluster use {}; ", some_of(here.iter(), "; "));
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

/// The caller holds something there, only not what the tool needs.
fn not_covered(held: &[SafeDatabaseView], asked: Asked<'_>) -> Outcome {
    let place = match asked.database {
        Some(_) => "database",
        None => "server",
    };
    let message = format!("your grants on this {place} do not cover {}", asked.tool);
    let each: Vec<String> = held
        .iter()
        .map(|view| {
            let unlocked = match view.tools.as_slice() {
                [] => "no tool on this server's kind".to_owned(),
                tools => tools.join(", "),
            };
            let actions = view.actions.join(", ");
            format!("{actions} on {}, which unlocks {unlocked}", view.name)
        })
        .collect();
    let hint = format!(
        "you hold {}; for more ask the gateway operator",
        some_of(each.iter(), "; ")
    );
    directed(OutcomeCode::Forbidden, &message, hint)
}

/// Every server the caller sees with its databases, as one line.
fn databases_in_reach(identity: &Identity, config: &ConfigFile, db_grants: &[Grant]) -> String {
    let servers: Vec<String> = visible_servers(identity, config, db_grants)
        .map(|server| {
            let kind = db_type_label(server.kind);
            let databases = held_on(identity, config, db_grants, server);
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
        "the servers and databases you can use: {}; list_servers describes the servers, whoami \
         says what each grant allows",
        some_of(servers.iter(), ", ")
    )
}

/// The first [`MAX_NAMES`] of `names`, and how many were left out.
fn some_of<'a>(names: impl ExactSizeIterator<Item = &'a String>, separator: &str) -> String {
    first_of(MAX_NAMES, names.map(String::as_str), separator)
}

/// The first `at_most` of `names`, and how many were left out.
pub(super) fn first_of<'a>(
    at_most: usize,
    names: impl ExactSizeIterator<Item = &'a str>,
    separator: &str,
) -> String {
    let more = names.len().saturating_sub(at_most);
    let shown: Vec<&str> = names.take(at_most).collect();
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
