//! DB-grant loader (#49). Projects the store's live grants into the same
//! `config::Grant` shape the YAML loader produces, so the merge engine can
//! fold both sources without caring where each grant came from.
//!
//! Spec: website/docs/initial-idea/12-dynamic-permissions.md §"Two sources, one
//! engine". Symmetric merge — neither source is privileged.
//!
//! One store round trip per load ([`PermissionsRepo::live_grants_for_sub`]).
//! Soft-deleted users and databases drop inside that query, so a re-created
//! `(server, db_name)` never silently inherits old grants.

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::sync::Arc;

use crate::config::{Action, Constraints, Grant};
use crate::state::permissions::{GrantAction, LiveGrant, PermissionsRepo, RepoError};

#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    #[error("permissions repo query failed")]
    Repo(#[from] RepoError),
    /// `permissions_grants.constraints` JSONB didn't deserialize to the
    /// schema. Fail-closed: the request that triggered the load must Deny,
    /// because we cannot safely interpret the grant.
    #[error("grant {grant_id} has malformed constraints JSON")]
    DecodeConstraints {
        grant_id: uuid::Uuid,
        #[source]
        source: serde_json::Error,
    },
    /// The grant points at a `permissions_databases` row whose server or
    /// database is literally `*`. The evaluator would read that as "any", so
    /// a grant on one row would cover every database. The admin API refuses
    /// such a row; a store filled by other tooling may still hold one.
    /// Fail-closed like [`Self::DecodeConstraints`].
    #[error(
        "grant {grant_id} names a database row called `*`, which is reserved for wildcard \
         grants; revoke it or rename the row"
    )]
    ReservedName { grant_id: uuid::Uuid },
    /// The task that loads ended without an answer: it panicked, or the
    /// runtime is shutting down.
    #[error("grants load task failed")]
    Task(#[source] tokio::task::JoinError),
}

/// Load the live DB grants attached to `user_sub`. Empty when the subject has
/// no live `permissions_users` row — the normal state for YAML-only users.
///
/// An expired row is left out before it is read: evaluation would pass over its
/// grant, so one nobody can read must not fail the load either.
///
/// A wildcard grant on server `*` stands, with a warning at every load. Unlike
/// a row *named* `*` it says what it means (`db_name_wildcard`), and the admin
/// API wrote it before 2.0: refusing it would deny every call of a subject
/// that has relied on it since.
pub async fn load_db_grants_for(
    repo: &dyn PermissionsRepo,
    user_sub: &str,
) -> Result<Vec<Grant>, LoadError> {
    load_snapshot(repo, user_sub)
        .await
        .map(|snapshot| Arc::unwrap_or_clone(snapshot.grants))
}

#[derive(Debug, Default)]
pub(crate) struct GrantSnapshot {
    pub grants: Arc<Vec<Grant>>,
    pub ids: Vec<uuid::Uuid>,
    pub revision: Option<String>,
}

pub(crate) async fn load_snapshot(
    repo: &dyn PermissionsRepo,
    user_sub: &str,
) -> Result<GrantSnapshot, LoadError> {
    let mut live = repo.live_grants_for_sub(user_sub).await?;
    let now = Utc::now();
    live.retain(|row| !has_expired(row, now));
    for grant in live
        .iter()
        .filter(|g| g.db_name.is_none() && g.server == "*")
    {
        tracing::warn!(
            grant_id = %grant.id,
            "wildcard grant on server `*` covers every database of every server, those added \
             later included; the admin API no longer writes one: replace it with a wildcard \
             grant per server"
        );
    }
    let mut rows = Vec::with_capacity(live.len());
    let mut ids = Vec::with_capacity(live.len());
    let mut grants = Vec::with_capacity(live.len());
    for row in live {
        let id = row.id;
        let grant = to_config_grant(row)?;
        rows.push((
            id,
            serde_json::json!([
                crate::config::shown(&grant.server),
                crate::config::shown(&grant.database),
                grant.action.as_str(),
                grant.constraints.require_reason,
                grant.constraints.row_limit,
                grant.constraints.statement_timeout_ms,
                grant.expires_at
            ]),
        ));
        ids.push(id);
        grants.push(grant);
    }
    rows.sort_unstable_by_key(|(id, _)| *id);
    let encoded = serde_json::json!(["dynamic-permissions-v1", rows]).to_string();
    let hex: String = Sha256::digest(encoded.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(GrantSnapshot {
        grants: Arc::new(grants),
        ids,
        revision: Some(format!("v1:{hex}")),
    })
}

/// Whether `row` decides nothing any more at `now`, as [`Grant::is_live_at`]
/// judges the grant it holds: the instant it expires is expired.
pub fn has_expired(row: &LiveGrant, now: DateTime<Utc>) -> bool {
    row.expires_at.is_some_and(|at| at <= now)
}

/// Project one store row. A wildcard becomes `database: "*"`, which the
/// evaluator matches against the databases the *config* declares; only a
/// wildcard grant may, so a row that spells `*` as a name is an error.
pub fn to_config_grant(grant: LiveGrant) -> Result<Grant, LoadError> {
    if let Some(db_name) = &grant.db_name
        && (db_name == "*" || grant.server == "*")
    {
        return Err(LoadError::ReservedName { grant_id: grant.id });
    }
    let constraints: Constraints = serde_json::from_value(grant.constraints).map_err(|source| {
        LoadError::DecodeConstraints {
            grant_id: grant.id,
            source,
        }
    })?;
    let database = grant.db_name.as_deref().unwrap_or("*");
    let mut config_grant = Grant::new(
        &grant.server,
        database,
        action_from_db(grant.action),
        constraints,
    );
    config_grant.expires_at = grant.expires_at;
    Ok(config_grant)
}

fn action_from_db(a: GrantAction) -> Action {
    match a {
        GrantAction::SchemaRead => Action::SchemaRead,
        GrantAction::QueryRead => Action::QueryRead,
        GrantAction::QueryWrite => Action::QueryWrite,
        GrantAction::HistoryRead => Action::HistoryRead,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(server: &str, db_name: Option<&str>) -> LiveGrant {
        LiveGrant {
            id: uuid::Uuid::nil(),
            server: server.into(),
            db_name: db_name.map(str::to_string),
            action: GrantAction::QueryRead,
            constraints: serde_json::json!({}),
            expires_at: None,
        }
    }

    /// Projected as it stands, a grant on one row named `*` would be a grant
    /// on every database of the server (or on that database of every server).
    #[test]
    fn a_row_named_star_never_becomes_a_wildcard() {
        for (server, db_name) in [("prod", "*"), ("*", "app"), ("*", "*")] {
            assert!(
                matches!(
                    to_config_grant(row(server, Some(db_name))),
                    Err(LoadError::ReservedName { .. })
                ),
                "{server}/{db_name}"
            );
        }
        let named = to_config_grant(row("prod", Some("prod-*-shard"))).unwrap();
        assert_eq!(named.database, "prod-*-shard");
        assert!(!named.covers_database("prod-1-shard"), "a literal, no glob");
        let wildcard = to_config_grant(row("prod", None)).unwrap();
        assert_eq!(wildcard.database, "*");
    }

    /// A row expires when its grant does, to the instant.
    #[test]
    fn a_row_expires_with_the_grant_it_holds() {
        let now = Utc::now();
        let moment = chrono::Duration::microseconds(1);
        for (expires_at, expired) in [
            (None, false),
            (Some(now + moment), false),
            (Some(now), true),
            (Some(now - moment), true),
        ] {
            let mut row = row("prod", None);
            row.expires_at = expires_at;
            assert_eq!(has_expired(&row, now), expired, "{expires_at:?}");
            let grant = to_config_grant(row).unwrap();
            assert_eq!(!grant.is_live_at(now), expired, "{expires_at:?}");
        }
    }
}
