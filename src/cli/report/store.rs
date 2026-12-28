//! The permissions store's live grants, as the resolver would load them.

use std::collections::BTreeMap;

use chrono::Utc;
use db_mcp_gateway::authz::loader::has_expired;
use db_mcp_gateway::authz::to_config_grant;
use db_mcp_gateway::config::{
    ConfigFile, ConfigLoadError, Grant, PermissionsDsnMissing, PermissionsStoreDriver,
};
use db_mcp_gateway::state::permissions::pg::export::all_live_grants;
use db_mcp_gateway::state::permissions::{GrantAction, LiveGrant, RepoError};
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlRow};
use sqlx::{MySqlPool, PgPool, Row};
use uuid::Uuid;

use super::super::CliError;
use super::{CONNECT_TIMEOUT, STATE_DB, database_error};

const MYSQL_STORE: &str = "permissions store (PERMISSIONS_DB_DSN)";

/// The grants one user holds in the store.
#[derive(Debug, Default)]
pub struct Stored {
    pub ids: Vec<Uuid>,
    /// Beside `ids`, one for one: `authz` takes a caller's grants as a slice.
    pub grants: Vec<Grant>,
}

/// Every live grant by its holder's `user_sub`; none with `driver: none`. An
/// expired one is passed over before it is read, as the resolver does: nobody
/// need be able to read it any more.
pub async fn stored_grants(
    config: &ConfigFile,
    state_db: &PgPool,
) -> Result<BTreeMap<String, Stored>, CliError> {
    let (store, rows) = match config.permissions_store_driver() {
        PermissionsStoreDriver::YamlOnly => return Ok(BTreeMap::new()),
        PermissionsStoreDriver::Pg => (STATE_DB, all_live_grants(state_db).await),
        PermissionsStoreDriver::Mysql => (MYSQL_STORE, mysql_grants(&mysql_pool()?).await),
    };
    let rows = rows.map_err(|err| store_error(store, &err))?;
    let now = Utc::now();
    let mut stored = BTreeMap::<String, Stored>::new();
    for (user_sub, row) in rows.into_iter().filter(|(_, row)| !has_expired(row, now)) {
        let id = row.id;
        // One the resolver cannot read costs its holder every call, so it is
        // what to fix first.
        let grant = to_config_grant(row).map_err(|err| CliError::Invalid(err.to_string()))?;
        let held = stored.entry(user_sub).or_default();
        held.ids.push(id);
        held.grants.push(grant);
    }
    Ok(stored)
}

/// Not `state::connect_permissions_mysql`: that one migrates.
fn mysql_pool() -> Result<MySqlPool, CliError> {
    let dsn = std::env::var("PERMISSIONS_DB_DSN")
        .map_err(|_| CliError::Invalid(PermissionsDsnMissing.to_string()))?;
    let options: MySqlConnectOptions = dsn
        .parse()
        .map_err(|_| ConfigLoadError::PermissionsDsnInvalid)?;
    Ok(MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_lazy_with(options))
}

/// [`all_live_grants`] of a MySQL store, which the gateway itself only asks for
/// one caller at a time: the same joins as its `live_grants_for_sub`.
async fn mysql_grants(pool: &MySqlPool) -> Result<Vec<(String, LiveGrant)>, RepoError> {
    let rows = sqlx::query(
        "SELECT u.user_sub, g.id, COALESCE(g.server, d.server) AS server, d.db_name, g.action, \
                g.constraints_json, g.expires_at \
         FROM permissions_grants g \
         JOIN permissions_users u ON u.id = g.user_id \
         LEFT JOIN permissions_databases d ON d.id = g.database_id AND d.deleted_at IS NULL \
         WHERE u.deleted_at IS NULL AND g.revoked_at IS NULL \
           AND (g.db_name_wildcard OR d.id IS NOT NULL) \
         ORDER BY u.user_sub, g.created_at, g.id",
    )
    .fetch_all(pool)
    .await?;
    let grant = |row: &MySqlRow| {
        let id = Uuid::parse_str(row.try_get("id")?);
        Ok((
            row.try_get("user_sub")?,
            LiveGrant {
                id: id.map_err(|err| sqlx::Error::Decode(err.into()))?,
                server: row.try_get("server")?,
                db_name: row.try_get("db_name")?,
                action: GrantAction::parse(row.try_get("action")?)?,
                constraints: row.try_get("constraints_json")?,
                expires_at: row.try_get("expires_at")?,
            },
        ))
    };
    rows.iter().map(grant).collect()
}

fn store_error(store: &'static str, err: &RepoError) -> CliError {
    match err {
        RepoError::Sqlx(err) => database_error(store, err),
        // `Display` never quotes row content.
        other => CliError::Invalid(format!("{store}: {other}")),
    }
}
