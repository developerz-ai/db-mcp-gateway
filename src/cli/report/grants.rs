//! Which grants the calls of the window needed.
//!
//! A call needs one action on one target. It needed every live grant that
//! covers both, since evaluation merges them all, and `authz` says which those
//! are: `query_read` covers a `describe_schema`, a wildcard what its `except:`
//! leaves. So a grant is unused when no call that worked fell under it, and
//! wider than used when every one of them would have been allowed by a lesser
//! action.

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
    RUN_QUERY, SAMPLE_TABLE, TABLE_STATS,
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

/// One grant, and the strongest action a call has needed it for so far.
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

    /// Credit every grant that covered `used`. Judged at its first call: a
    /// grant that has expired since was needed by that one.
    pub fn note(&mut self, used: &Use) {
        let Some(action) = needed(&used.tool, used.wrote) else {
            return;
        };
        let caller = caller(used);
        let target = (used.server_name.as_str(), used.database_name.as_str());
        let stored = self.stored.get(&used.user_sub);
        let stored = stored.map_or(&[][..], |held| held.grants.as_slice());
        let permissions = &self.config.permissions;
        for held in matching_grants(&caller, action, target, permissions, stored, used.first_at) {
            let credited = match held.source {
                GrantSource::Yaml(_) => self
                    .yaml
                    .iter_mut()
                    .find(|yaml| std::ptr::eq(yaml.grant, held.grant))
                    .map(|yaml| &mut yaml.used_for),
                GrantSource::Db(index) => self
                    .stored_used
                    .get_mut(&used.user_sub)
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

/// The caller as `authz` knew it: the groups are the ones the row recorded.
fn caller(used: &Use) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: used.user_sub.clone(),
        user_email: String::new(),
        groups: used.groups.0.clone(),
        issued_at: used.first_at,
        kind: if is_service_subject(&used.user_sub) {
            IdentityKind::Service
        } else {
            IdentityKind::Sso
        },
    }
}

/// The action a call of `tool` that worked was allowed by; `None` for the
/// discovery tools, which answer without a grant.
fn needed(tool: &str, wrote: bool) -> Option<Action> {
    match tool {
        DESCRIBE_SCHEMA | TABLE_STATS | DB_ACTIVITY => Some(Action::SchemaRead),
        RUN_QUERY | EXPLAIN if wrote => Some(Action::QueryWrite),
        RUN_QUERY | EXPLAIN | SAMPLE_TABLE | CANCEL_QUERY => Some(Action::QueryRead),
        ADVANCE_FENCE => Some(Action::QueryWrite),
        GET_QUERY_HISTORY => Some(Action::HistoryRead),
        _ if READ_TOOLS.contains(&tool) => Some(Action::ClusterRead),
        _ if ACT_TOOLS.contains(&tool) => Some(Action::ClusterAct),
        _ if MINT_TOOLS.contains(&tool) => Some(Action::Mint),
        _ => None,
    }
}

#[cfg(test)]
#[path = "grants_tests.rs"]
mod tests;
