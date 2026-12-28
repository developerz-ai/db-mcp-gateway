//! The permissions store's live grants, as the resolver would load them.

use std::collections::BTreeMap;

use db_mcp_gateway::authz::to_config_grant;
use db_mcp_gateway::config::{
    ConfigFile, ConfigLoadError, Grant, PermissionsDsnMissing, PermissionsStoreDriver,
};
use db_mcp_gateway::state::permissions::mysql::MysqlPermissionsRepo;
use db_mcp_gateway::state::permissions::pg::export::all_live_grants;
use db_mcp_gateway::state::permissions::{LiveGrant, Page, PermissionsRepo, RepoError};
use sqlx::PgPool;
use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions};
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

/// Every live grant by its holder's `user_sub`; none with `driver: none`.
pub async fn stored_grants(
    config: &ConfigFile,
    state_db: &PgPool,
) -> Result<BTreeMap<String, Stored>, CliError> {
    let (store, rows) = match config.permissions_store_driver() {
        PermissionsStoreDriver::YamlOnly => return Ok(BTreeMap::new()),
        PermissionsStoreDriver::Pg => (STATE_DB, all_live_grants(state_db).await),
        PermissionsStoreDriver::Mysql => (MYSQL_STORE, mysql_grants(&mysql_repo()?).await),
    };
    let rows = rows.map_err(|err| store_error(store, &err))?;
    let mut stored = BTreeMap::<String, Stored>::new();
    for (user_sub, row) in rows {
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
fn mysql_repo() -> Result<MysqlPermissionsRepo, CliError> {
    let dsn = std::env::var("PERMISSIONS_DB_DSN")
        .map_err(|_| CliError::Invalid(PermissionsDsnMissing.to_string()))?;
    let options: MySqlConnectOptions = dsn
        .parse()
        .map_err(|_| ConfigLoadError::PermissionsDsnInvalid)?;
    let pool = MySqlPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_lazy_with(options);
    Ok(MysqlPermissionsRepo::new(pool))
}

async fn mysql_grants(repo: &MysqlPermissionsRepo) -> Result<Vec<(String, LiveGrant)>, RepoError> {
    let mut grants = Vec::new();
    for page in 0.. {
        let offset = page * Page::MAX_LIMIT;
        let users = repo
            .list_users(Page::new(Some(Page::MAX_LIMIT), Some(offset)))
            .await?;
        for user in &users {
            let held = repo.live_grants_for_sub(&user.user_sub).await?;
            grants.extend(held.into_iter().map(|grant| (user.user_sub.clone(), grant)));
        }
        if users.len() < Page::MAX_LIMIT as usize {
            break;
        }
    }
    Ok(grants)
}

fn store_error(store: &'static str, err: &RepoError) -> CliError {
    match err {
        RepoError::Sqlx(err) => database_error(store, err),
        // `Display` never quotes row content.
        other => CliError::Invalid(format!("{store}: {other}")),
    }
}
