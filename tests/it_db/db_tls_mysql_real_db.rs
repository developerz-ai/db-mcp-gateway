//! What the gateway's connections to the MySQL permissions store verify in the
//! server's certificate, set by the DSN's `ssl-mode` and `ssl-ca`. As
//! `db_tls_real_db` does for Postgres: real handshakes, with a front whose
//! certificates the test controls before the dev MySQL.

use std::num::NonZeroU32;
use std::path::Path;

use db_mcp_gateway::state::{self, StateDbError};
use sqlx::{Connection, MySqlConnection};
use tempfile::TempDir;

use crate::common::env::mysql_dsn;
use crate::db_tls_support::{
    Ca, Front, HOST, KEY_KINDS, Leaf, REFUSED, Trusted, mysql_front, refusal, rendered,
};

fn upstream() -> (String, u16) {
    let dsn = url::Url::parse(&mysql_dsn()).expect("MySQL DSN");
    let host = dsn.host_str().expect("host").to_owned();
    (host, dsn.port().unwrap_or(3306))
}

fn password() -> String {
    let dsn = url::Url::parse(&mysql_dsn()).expect("MySQL DSN");
    dsn.password().expect("the dev store has one").to_owned()
}

/// The permissions store's DSN through `front`, with `mode` and `ca`.
fn dsn(front: &Front, mode: &str, ca: Option<&Path>) -> String {
    let mut dsn = url::Url::parse(&mysql_dsn()).expect("MySQL DSN");
    dsn.set_host(Some(HOST)).expect("host");
    dsn.set_port(Some(front.port)).expect("port");
    dsn.query_pairs_mut().append_pair("ssl-mode", mode);
    if let Some(ca) = ca {
        let ca = ca.to_str().expect("UTF-8 path");
        dsn.query_pairs_mut().append_pair("ssl-ca", ca);
    }
    dsn.into()
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_store_is_verified_against_the_dsns_ca() {
    let dir = TempDir::new().expect("tempdir");
    let ca = Ca::new();
    let trusted = ca.write_ca_file(Trusted::Signer, dir.path());

    let front = mysql_front(ca.acceptor(Leaf::Valid), upstream()).await;
    let url = dsn(&front, "VERIFY_IDENTITY", Some(&trusted));
    let pool = state::connect_permissions_mysql(&url, NonZeroU32::MIN)
        .await
        .expect("the right CA");
    let granted: i64 = sqlx::query_scalar("SELECT count(*) FROM permissions_users")
        .fetch_one(&pool)
        .await
        .expect("a read of the migrated store");
    assert!(granted >= 0);
    pool.close().await;
    assert!(front.completed() > 0, "the pool went through the front");

    for (leaf, trusted, reason) in REFUSED {
        let front = mysql_front(ca.acceptor(leaf), upstream()).await;
        let ca_file = ca.write_ca_file(trusted, dir.path());
        let url = dsn(&front, "VERIFY_IDENTITY", Some(&ca_file));
        let err = state::connect_permissions_mysql(&url, NonZeroU32::MIN)
            .await
            .expect_err("the certificate must be refused");
        let text = rendered(&err);
        assert!(
            !text.contains(&password()),
            "{reason:?}: the error holds the password"
        );
        let StateDbError::Connect(source) = err else {
            panic!("{reason:?}: {text}");
        };
        assert!(front.got_no_login(), "{reason:?}");
        assert_eq!(refusal(&source), Some(reason), "{text}");
    }
}

/// `ssl-mode=REQUIRED` encrypts and verifies nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_required_store_is_encrypted_whatever_its_certificate() {
    let ca = Ca::new();
    for leaf in [Leaf::Valid, Leaf::OtherHost, Leaf::Expired] {
        let front = mysql_front(ca.acceptor(leaf), upstream()).await;
        let connection = MySqlConnection::connect(&dsn(&front, "REQUIRED", None))
            .await
            .unwrap_or_else(|err| panic!("{leaf:?}: {err}"));
        connection.close().await.expect("close");
        assert_eq!(front.completed(), 1, "{leaf:?}: it must be encrypted");
    }
}

/// See the test of this name in `db_tls_real_db`.
#[tokio::test]
#[serial_test::parallel(world)]
async fn every_kind_of_server_key_is_verified_in_both_tls_versions() {
    let dir = TempDir::new().expect("tempdir");
    let mut refused = Vec::new();
    for kind in KEY_KINDS {
        let ca = Ca::of_kind(kind);
        let trusted = ca.write_ca_file(Trusted::Signer, dir.path());
        for version in rustls::ALL_VERSIONS {
            let front = mysql_front(ca.acceptor_for(version), upstream()).await;
            let url = dsn(&front, "VERIFY_IDENTITY", Some(&trusted));
            match MySqlConnection::connect(&url).await {
                Ok(connection) => connection.close().await.expect("close"),
                Err(err) => refused.push(format!("{kind:?} {:?}: {err}", version.version)),
            }
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}
