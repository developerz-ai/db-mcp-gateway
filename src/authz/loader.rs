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
}

/// Load the live DB grants attached to `user_sub`. Empty when the subject has
/// no live `permissions_users` row — the normal state for YAML-only users.
///
/// A wildcard grant on server `*` stands, with a warning at every load. Unlike
/// a row *named* `*` it says what it means (`db_name_wildcard`), and the admin
/// API wrote it before 2.0: refusing it would deny every call of a subject
/// that has relied on it since.
pub async fn load_db_grants_for(
    repo: &dyn PermissionsRepo,
    user_sub: &str,
) -> Result<Vec<Grant>, LoadError> {
    let live = repo.live_grants_for_sub(user_sub).await?;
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
    live.into_iter().map(to_config_grant).collect()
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
}
