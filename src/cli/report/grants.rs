//! Which grants the calls of the window needed.
//!
//! A tool asks for one action on its target, some for a second. Every live
//! grant that covers one of them took part in the call, since evaluation merges
//! them all, and `authz` says which those are: `query_read` covers a
//! `describe_schema`, a wildcard what its `except:` leaves. So a grant is unused
//! when it took part in no call that was let through, and wider than used when
//! a lesser action would have taken part in each of them just so.
//!
//! People remove grants on the strength of this. So a call whose row leaves
//! open what it asked for, or as whom, is credited to every grant that may have
//! taken part.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use db_mcp_gateway::auth::session::is_service_subject;
use db_mcp_gateway::auth::{Identity, IdentityKind, SessionId};
use db_mcp_gateway::authz::{GrantSource, matching_grants};
use db_mcp_gateway::config::schema::Subject;
use db_mcp_gateway::config::{Action, ConfigFile, Grant, GrantScope, shown};
use db_mcp_gateway::state::audit::report::{Top, Use};
use db_mcp_gateway::tools::cluster::{ACT_TOOLS, MINT_TOOLS, READ_TOOLS};
use db_mcp_gateway::tools::{
    ADVANCE_FENCE, CANCEL_QUERY, DB_ACTIVITY, DESCRIBE_SCHEMA, EXPLAIN, GET_QUERY_HISTORY,
    LIST_DATABASES, LIST_SERVERS, RUN_QUERY, SAMPLE_TABLE, TABLE_STATS, WHOAMI,
};
use serde::Serialize;

use super::store::Stored;

/// Grants one report lists.
const SHOWN: usize = 100;

/// The least-privilege part of the report.
#[derive(Debug, Serialize)]
pub struct GrantReview {
    /// Why nothing below was judged; `None` when it was.
    pub not_judged: Option<String>,
    /// Grants no call needed, then those a lesser action would have served.
    pub unneeded: Top<UnneededGrant>,
    /// Service accounts that made no call at all.
    pub silent_service_accounts: Vec<String>,
}

impl GrantReview {
    pub fn not_judged(why: String) -> Self {
        Self {
            not_judged: Some(why),
            unneeded: Top::new(Vec::new(), 0),
            silent_service_accounts: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct UnneededGrant {
    /// `permissions[0].grants[2]`, or the id of a grant in the store.
    pub grant: String,
    /// Exactly one of `group` and `user` is set. A store grant has a `user`.
    pub group: Option<String>,
    pub user: Option<String>,
    pub server: String,
    /// `None` on a cluster grant, which has a `scope`.
    pub database: Option<String>,
    pub except: Vec<String>,
    pub scope: Option<GrantScope>,
    pub action: &'static str,
    pub expires_at: Option<DateTime<Utc>>,
    /// The most a call needed it for, always less than `action`; `None` when
    /// no call needed it.
    pub used_for: Option<&'static str>,
}

/// One grant, and the strongest action a call has, or may have, needed it for
/// so far.
#[derive(Debug)]
struct Held<'c> {
    entry: String,
    subject: &'c Subject,
    grant: &'c Grant,
    used_for: Option<Action>,
}

#[derive(Debug)]
pub struct Review<'c> {
    config: &'c ConfigFile,
    yaml: Vec<Held<'c>>,
    stored: BTreeMap<String, Stored>,
    /// Beside each user's `stored` grants, one for one.
    stored_used: BTreeMap<String, Vec<Option<Action>>>,
}

impl<'c> Review<'c> {
    pub fn of(config: &'c ConfigFile, stored: BTreeMap<String, Stored>) -> Self {
        let yaml = config.yaml_grants().map(|(entry, subject, grant)| Held {
            entry,
            subject,
            grant,
            used_for: None,
        });
        let unused = stored
            .iter()
            .map(|(user, held)| (user.clone(), vec![None; held.grants.len()]));
        Self {
            config,
            yaml: yaml.collect(),
            stored_used: unused.collect(),
            stored,
        }
    }

    /// Credit every grant that covered `used`, or may have. Judged when the
    /// first of the calls began: a grant that has expired since was needed by
    /// that one.
    pub fn note(&mut self, used: &Use) {
        let caller = caller(used, self.config);
        let databases = match &used.database_name {
            Some(database) => vec![database.as_str()],
            None => databases_of(self.config, &used.server_name),
        };
        for database in databases {
            for action in asked_about(used) {
                let target = (used.server_name.as_str(), database);
                self.credit(&caller, *action, target, used.first_at);
            }
        }
    }

    fn credit(
        &mut self,
        caller: &Identity,
        action: Action,
        target: (&str, &str),
        at: DateTime<Utc>,
    ) {
        let user = &caller.user_sub;
        let stored = self.stored.get(user);
        let stored = stored.map_or(&[][..], |held| held.grants.as_slice());
        let permissions = &self.config.permissions;
        for held in matching_grants(caller, action, target, permissions, stored, at) {
            let credited = match held.source {
                GrantSource::Yaml(_) => self
                    .yaml
                    .iter_mut()
                    .find(|yaml| std::ptr::eq(yaml.grant, held.grant))
                    .map(|yaml| &mut yaml.used_for),
                GrantSource::Db(index) => self
                    .stored_used
                    .get_mut(user)
                    .and_then(|grants| grants.get_mut(index)),
            };
            if let Some(used_for) = credited
                && used_for.is_none_or(|known| action.includes(known))
            {
                *used_for = Some(action);
            }
        }
    }

    pub fn finish(self, silent_service_accounts: Vec<String>) -> GrantReview {
        let yaml = self.yaml.iter().filter_map(|held| {
            unneeded(held.entry.clone(), held.subject, held.grant, held.used_for)
        });
        let stored = self.stored.iter().flat_map(|(user, held)| {
            let subject = Subject::User(user.clone());
            let used = self.stored_used.get(user).into_iter().flatten();
            held.ids.iter().zip(&held.grants).zip(used).filter_map(
                move |((id, grant), used_for)| unneeded(id.to_string(), &subject, grant, *used_for),
            )
        });
        let mut grants: Vec<UnneededGrant> = yaml.chain(stored).collect();
        // Stable: within each half they stand as the config lists them.
        grants.sort_by_key(|grant| grant.used_for.is_some());
        let total = grants.len();
        grants.truncate(SHOWN);
        GrantReview {
            not_judged: None,
            unneeded: Top::new(grants, total),
            silent_service_accounts,
        }
    }
}

/// The listing of a grant, unless a call needed all of its action.
fn unneeded(
    entry: String,
    subject: &Subject,
    grant: &Grant,
    used_for: Option<Action>,
) -> Option<UnneededGrant> {
    if used_for == Some(grant.action) {
        return None;
    }
    let (group, user) = match subject {
        Subject::Group(name) => (Some(shown(name).to_owned()), None),
        Subject::User(sub) => (None, Some(shown(sub).to_owned())),
    };
    Some(UnneededGrant {
        grant: entry,
        group,
        user,
        server: shown(&grant.server).to_owned(),
        database: grant
            .scope
            .is_none()
            .then(|| shown(&grant.database).to_owned()),
        except: grant
            .except
            .iter()
            .map(|name| shown(name).to_owned())
            .collect(),
        scope: grant.scope.clone(),
        action: grant.action.as_str(),
        expires_at: grant.expires_at,
        used_for: used_for.map(Action::as_str),
    })
}

/// The caller as `authz` knew it. The groups are the ones the row recorded; one
/// that recorded none may have been anybody's.
fn caller(used: &Use, config: &ConfigFile) -> Identity {
    let every_group = || {
        let groups = config
            .permissions
            .iter()
            .filter_map(|block| match &block.subject {
                Subject::Group(name) => Some(name.clone()),
                Subject::User(_) => None,
            });
        groups.collect()
    };
    Identity {
        session_id: SessionId::new(),
        user_sub: used.user_sub.clone(),
        user_email: String::new(),
        groups: used
            .groups
            .as_ref()
            .map_or_else(every_group, |groups| groups.0.clone()),
        issued_at: used.first_at,
        kind: if is_service_subject(&used.user_sub) {
            IdentityKind::Service
        } else {
            IdentityKind::Sso
        },
    }
}

fn databases_of<'c>(config: &'c ConfigFile, server: &str) -> Vec<&'c str> {
    let named = config.servers.iter().filter(|known| known.name == server);
    let databases = named.flat_map(|server| &server.databases);
    databases.map(|database| database.name.as_str()).collect()
}

/// Every action whose grants took part in the call: those its tool asks `authz`
/// about, whether to allow it or for the limits it runs under. Where the row
/// does not say, those it may have asked about. None for a tool that answers
/// whoever asks.
fn asked_about(used: &Use) -> &'static [Action] {
    use Action::*;
    match used.tool.as_str() {
        WHOAMI | LIST_SERVERS => &[],
        // Documents are read under the limits of `query_read`, the rest under
        // those of `schema_read`.
        DESCRIBE_SCHEMA if used.sampled => &[SchemaRead, QueryRead],
        DESCRIBE_SCHEMA | TABLE_STATS | DB_ACTIVITY => &[SchemaRead],
        // With a `server`, on which it shows what `schema_read` covers.
        LIST_DATABASES => &[SchemaRead],
        RUN_QUERY | EXPLAIN if used.access.as_deref() == Some("read") => &[QueryRead],
        // `query_write` lets a write in, and it runs under the limits of
        // `query_read`.
        RUN_QUERY | EXPLAIN => &[QueryRead, QueryWrite],
        SAMPLE_TABLE | CANCEL_QUERY => &[QueryRead],
        ADVANCE_FENCE => &[QueryWrite],
        GET_QUERY_HISTORY => &[HistoryRead],
        tool if READ_TOOLS.contains(&tool) => &[ClusterRead],
        tool if ACT_TOOLS.contains(&tool) => &[ClusterAct],
        tool if MINT_TOOLS.contains(&tool) => &[Mint],
        // A tool of another release.
        _ => &[
            SchemaRead,
            QueryRead,
            QueryWrite,
            HistoryRead,
            ClusterRead,
            ClusterAct,
            Mint,
        ],
    }
}

#[cfg(test)]
#[path = "grants_tests.rs"]
mod tests;
