//! Which `tools/list` a caller is answered, from its YAML and DB grants.

use std::net::TcpListener;
use std::sync::Arc;

use chrono::{TimeDelta, Utc};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

use super::*;
use crate::auth::{IdentityKind, SessionId};
use crate::config::{Action, Constraints};
use crate::state::permissions::pg::PgPermissionsRepo;
use crate::transport::app_state::offline_for_tests;

/// `prod` mixes a writable and a read-only database, every `lab` database is
/// writable, `docs` is an engine the gateway never writes to.
const YAML: &str = r#"
servers:
  - name: prod
    kind: postgres
    description: Prod
    host: prod.db.internal
    databases:
      - { name: app, role: ro, password: pw }
      - { name: sandbox, role: ro, password: pw, write_role: rw, write_password: pw }
  - name: lab
    kind: postgres
    description: Lab
    host: lab.db.internal
    databases:
      - { name: one, role: ro, password: pw, write_role: rw, write_password: pw }
      - { name: two, role: ro, password: pw, write_role: rw, write_password: pw }
  - name: docs
    kind: mongo
    description: Documents
    host: docs.db.internal
    databases:
      - { name: content, role: ro, password: pw }

permissions:
  - group: readers
    grants:
      - { server: prod, database: "*", action: query_read }
      - { server: docs, database: "*", action: query_read }
      - { server: prod, database: app, action: history_read }
  - group: sandbox-writers
    grants:
      - { server: prod, database: sandbox, action: query_write }
  - group: lab-writers
    grants:
      - { server: lab, database: "*", action: query_write }
"#;

fn config() -> ConfigFile {
    ConfigFile::from_yaml_str(YAML).expect("yaml parses")
}

fn identity(groups: &[&str], kind: IdentityKind) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".to_string(),
        user_email: "u@example.com".to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        issued_at: Utc::now(),
        kind,
    }
}

fn write_grant(server: &str, database: &str) -> Grant {
    Grant::new(server, database, Action::QueryWrite, Constraints::default())
}

/// The very list every caller got before hints followed the caller.
fn is_mutating_list(list: &ToolsListResult) -> bool {
    std::ptr::eq(list, &*TOOLS_LIST)
}

fn mutating_for(groups: &[&str], db_grants: &[Grant]) -> bool {
    let identity = identity(groups, IdentityKind::Sso);
    is_mutating_list(list_for(&identity, &config(), db_grants))
}

#[test]
fn no_write_grant_is_read_only() {
    assert!(!mutating_for(&["readers"], &[]));
    assert!(!mutating_for(&[], &[]), "no grant at all");
}

#[test]
fn one_writable_database_is_enough_for_the_mutating_list() {
    assert!(mutating_for(&["sandbox-writers"], &[]));
    assert!(mutating_for(&["readers", "sandbox-writers"], &[]));
}

#[test]
fn a_wildcard_write_is_mutating() {
    assert!(mutating_for(&["lab-writers"], &[]));
}

#[test]
fn a_db_write_grant_is_mutating() {
    assert!(mutating_for(
        &["readers"],
        &[write_grant("prod", "sandbox")]
    ));
    assert!(mutating_for(&[], &[write_grant("lab", "*")]));
    assert!(mutating_for(&[], &[write_grant("*", "*")]));
}

#[test]
fn a_db_write_grant_counts_until_it_expires() {
    let expiring = |offset: TimeDelta| {
        let mut grant = write_grant("prod", "sandbox");
        grant.expires_at = Some(Utc::now() + offset);
        grant
    };
    assert!(mutating_for(&["readers"], &[expiring(TimeDelta::hours(1))]));
    assert!(!mutating_for(
        &["readers"],
        &[expiring(TimeDelta::seconds(-1))]
    ));
}

/// The `writes` rule of `list_databases` and `whoami`: a `query_write` grant
/// counts where a write can land, a Postgres database with a `write_role`.
#[test]
fn a_write_grant_that_can_land_nowhere_is_read_only() {
    for (server, database, why) in [
        ("gone", "*", "no such server"),
        ("prod", "gone", "no such database"),
        ("prod", "app", "no write_role"),
        ("docs", "*", "engine without writes"),
    ] {
        assert!(
            !mutating_for(&["readers"], &[write_grant(server, database)]),
            "{why}"
        );
    }
    assert!(
        mutating_for(&["readers"], &[write_grant("prod", "*")]),
        "the wildcard also covers `sandbox`, which has a write_role"
    );
}

async fn advertised_to(identity: Option<&Identity>, cache: &PermissionsCache) -> bool {
    let list = advertised(identity, &config(), cache, Uuid::new_v4()).await;
    is_mutating_list(list)
}

#[tokio::test]
async fn unreadable_db_grants_fall_back_to_the_mutating_list() {
    let cache = offline_for_tests().mcp.permissions_cache;
    let reader = identity(&["readers"], IdentityKind::Sso);
    assert!(advertised_to(Some(&reader), &cache).await);
}

/// A service account's grants are YAML only (spec 14), so an unreachable
/// store leaves nothing about them in doubt.
#[tokio::test]
async fn a_service_account_does_not_depend_on_the_store() {
    let cache = offline_for_tests().mcp.permissions_cache;
    let reader = identity(&["readers"], IdentityKind::Service);
    let writer = identity(&["sandbox-writers"], IdentityKind::Service);
    assert!(!advertised_to(Some(&reader), &cache).await);
    assert!(advertised_to(Some(&writer), &cache).await);
}

#[tokio::test]
async fn no_identity_is_the_mutating_list() {
    assert!(advertised_to(None, &PermissionsCache::yaml_only()).await);
}

/// A store that accepts the connection and never answers: the list must not
/// wait for the pool's own, longer, timeout.
#[tokio::test]
async fn a_hung_store_does_not_hold_the_list() {
    let silent = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = silent.local_addr().expect("address").port();
    let pool = PgPoolOptions::new()
        .acquire_timeout(GRANTS_WAIT * 10)
        .connect_lazy_with(PgConnectOptions::new().host("127.0.0.1").port(port));
    let cache = PermissionsCache::new(
        Arc::new(PgPermissionsRepo::new(pool)),
        Duration::from_secs(60),
    );
    let reader = identity(&["readers"], IdentityKind::Sso);

    let answer = tokio::time::timeout(GRANTS_WAIT * 3, advertised_to(Some(&reader), &cache)).await;
    assert!(answer.expect("answered within the wait"));
}
