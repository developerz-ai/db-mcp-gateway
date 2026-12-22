//! What the gateway's Postgres connections verify in the server's certificate:
//! a target's, set by `tls` and `tls_ca_file`, and the state DB's, set by the
//! URL. The handshakes and the queries behind them are real; the dev servers
//! speak no TLS, so a front stands before them (`db_tls_support`).
//!
//! A refused certificate must be refused before the login is sent, for its own
//! reason, and nothing printed about it may hold the password.
//!
//! Audit assertion intentionally skipped: these drive the adapter and the
//! state pool directly, never the tool-dispatch path that writes audit rows.

use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Server, Tls};
use db_mcp_gateway::exec::{Access, DbAdapter, ExecQuery, PgAdapter, PoolSizing};
use db_mcp_gateway::state::{self, StateDbError};
use sqlx::{Connection, PgConnection};
use tempfile::TempDir;
use tracing::instrument::WithSubscriber;

use crate::boot_binary::{BinaryGateway, service_only_yaml};
use crate::common::env::state_db_url;
use crate::common::log_capture::BufWriter;
use crate::common::pg_target::{TARGET_HOST, TARGET_PASSWORD, database, server, target_port};
use crate::db_tls_support::{
    Ca, Front, HOST, KEY_KINDS, Leaf, REFUSED, Trusted, holds_password_of, postgres_front, refusal,
    rendered,
};

const TOKEN: &str = "dbmcp_svc_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn target_front(ca: &Ca, leaf: Leaf) -> Front {
    postgres_front(ca.acceptor(leaf), (TARGET_HOST.to_owned(), target_port())).await
}

/// One read of the target through `front`, as a tool call makes it. On
/// failure, everything the error and the log lines say.
async fn read_target(front: &Front, tls: Tls, ca: Option<&Path>) -> Result<String, String> {
    let server = Server {
        host: HOST.to_owned(),
        port: front.port,
        tls,
        tls_ca_file: ca.map(Path::to_owned),
        ..server()
    };
    let logs = BufWriter::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_writer(logs.clone())
        .finish();
    let read = async {
        let sizing = PoolSizing::default();
        let adapter = PgAdapter::open(&server, &database(), sizing, DetachedTasks::new()).await?;
        adapter
            .execute(ExecQuery {
                sql: "SELECT 42 AS answer",
                binds: &[],
                statement_timeout_ms: Some(5_000),
                row_limit: 1,
                access: Access::ReadOnly,
                dry_run: false,
                request_id: uuid::Uuid::new_v4(),
            })
            .await
    };
    match read.with_subscriber(subscriber).await {
        Ok(result) => Ok(serde_json::json!(result.rows).to_string()),
        Err(err) => Err(format!("{}\n{}", rendered(&err), logs.contents())),
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_target_is_verified_against_its_ca_file() {
    let dir = TempDir::new().expect("tempdir");
    let ca = Ca::new();
    let trusted = ca.write_ca_file(Trusted::Signer, dir.path());

    let front = target_front(&ca, Leaf::Valid).await;
    let read = read_target(&front, Tls::VerifyFull, Some(&trusted)).await;
    assert_eq!(read.as_deref(), Ok("[[42]]"));
    assert!(front.completed() > 0, "the read went through the front");

    for (leaf, trusted, reason) in REFUSED {
        let front = target_front(&ca, leaf).await;
        let ca_file = ca.write_ca_file(trusted, dir.path());
        let refused = read_target(&front, Tls::VerifyFull, Some(&ca_file))
            .await
            .expect_err("the certificate must be refused");
        assert!(front.got_no_login(), "{reason:?}");
        // Never the text itself: it would be the leak.
        assert!(
            !refused.contains(TARGET_PASSWORD),
            "{reason:?}: the error or a log line holds the password"
        );
    }

    // The public roots alone do not hold this CA.
    let front = target_front(&ca, Leaf::Valid).await;
    let refused = read_target(&front, Tls::VerifyFull, None).await;
    assert!(refused.is_err(), "the public roots do not know this CA");
    assert!(front.got_no_login());
}

/// `tls: required`, the default, encrypts and verifies nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_required_target_is_encrypted_whatever_its_certificate() {
    let ca = Ca::new();
    for leaf in [Leaf::Valid, Leaf::OtherHost, Leaf::Expired] {
        let front = target_front(&ca, leaf).await;
        let read = read_target(&front, Tls::Required, None).await;
        assert_eq!(read.as_deref(), Ok("[[42]]"), "{leaf:?}");
        assert!(
            front.completed() > 0,
            "{leaf:?}: the read must be encrypted"
        );
    }
}

fn state_upstream() -> (String, u16) {
    let url = url::Url::parse(&state_db_url()).expect("state DB url");
    let host = url.host_str().expect("host").to_owned();
    (host, url.port().unwrap_or(5432))
}

/// The state DB's URL through the front on `port`, as an operator writes it
/// for `sslmode=verify-full`.
fn verified_state_url(port: u16, ca: &Path) -> url::Url {
    let mut url = url::Url::parse(&state_db_url()).expect("state DB url");
    url.set_host(Some(HOST)).expect("host");
    url.set_port(Some(port)).expect("port");
    verify_full(url, ca)
}

fn verify_full(mut url: url::Url, ca: &Path) -> url::Url {
    url.query_pairs_mut()
        .append_pair("sslmode", "verify-full")
        .append_pair("sslrootcert", ca.to_str().expect("UTF-8 path"));
    url
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_state_db_url_verifies_the_server() {
    let dir = TempDir::new().expect("tempdir");
    let ca = Ca::new();
    let trusted = ca.write_ca_file(Trusted::Signer, dir.path());
    let connect = async |front: &Front, ca: &Path| {
        state::connect(verified_state_url(front.port, ca).as_str(), NonZeroU32::MIN).await
    };

    let front = postgres_front(ca.acceptor(Leaf::Valid), state_upstream()).await;
    let pool = connect(&front, &trusted).await.expect("the right CA");
    pool.close().await;
    assert!(front.completed() > 0, "the pool went through the front");

    for (leaf, trusted, reason) in REFUSED {
        let front = postgres_front(ca.acceptor(leaf), state_upstream()).await;
        let err = connect(&front, &ca.write_ca_file(trusted, dir.path()))
            .await
            .expect_err("the certificate must be refused");
        let text = rendered(&err);
        assert!(
            !holds_password_of(&text, &state_db_url()),
            "{reason:?}: the error holds the password"
        );
        let StateDbError::Connect(source) = err else {
            panic!("{reason:?}: {text}");
        };
        assert!(front.got_no_login(), "{reason:?}");
        assert_eq!(refusal(&source), Some(reason), "{text}");
    }

    // Straight to the dev server, which offers no TLS: never in the clear.
    let direct = url::Url::parse(&state_db_url()).expect("state DB url");
    let url = verify_full(direct, &trusted);
    let refused = PgConnection::connect(url.as_str()).await.map(drop);
    assert!(matches!(refused, Err(sqlx::Error::Tls(_))), "{refused:?}");
}

/// What `got_no_login` rests on: a client that does not ask for TLS is seen.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_login_in_the_clear_does_not_go_unseen() {
    let front = postgres_front(Ca::new().acceptor(Leaf::Valid), state_upstream()).await;
    let mut url = url::Url::parse(&state_db_url()).expect("state DB url");
    url.set_host(Some(HOST)).expect("host");
    url.set_port(Some(front.port)).expect("port");
    url.query_pairs_mut().append_pair("sslmode", "disable");
    let answered = PgConnection::connect(url.as_str()).await.is_ok();
    assert!(!answered && !front.got_no_login());
}

/// A certificate's key is the server's choice. P-521 needs aws-lc-rs: with
/// `ring` behind sqlx these servers were refused.
#[tokio::test]
#[serial_test::parallel(world)]
async fn every_kind_of_server_key_is_verified_in_both_tls_versions() {
    let dir = TempDir::new().expect("tempdir");
    let mut refused = Vec::new();
    for kind in KEY_KINDS {
        let ca = Ca::of_kind(kind);
        let trusted = ca.write_ca_file(Trusted::Signer, dir.path());
        for version in rustls::ALL_VERSIONS {
            let front = postgres_front(ca.acceptor_for(version), state_upstream()).await;
            let url = verified_state_url(front.port, &trusted);
            match PgConnection::connect(url.as_str()).await {
                Ok(connection) => connection.close().await.expect("close"),
                Err(err) => refused.push(format!("{kind:?} {:?}: {err}", version.version)),
            }
        }
    }
    assert!(refused.is_empty(), "{refused:#?}");
}

/// `sslcert` and `sslkey`: the server asks the gateway for a certificate too.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_state_db_url_presents_a_client_certificate() {
    let dir = TempDir::new().expect("tempdir");
    for kind in KEY_KINDS {
        let ca = Ca::of_kind(kind);
        let trusted = ca.write_ca_file(Trusted::Signer, dir.path());
        let (cert, key) = ca.write_client(dir.path());
        let front = postgres_front(ca.mutual_acceptor(), state_upstream()).await;
        let mut url = verified_state_url(front.port, &trusted);

        let without = PgConnection::connect(url.as_str()).await.map(drop);
        assert!(without.is_err(), "{kind:?}: the server wants a certificate");

        url.query_pairs_mut()
            .append_pair("sslcert", cert.to_str().expect("UTF-8 path"))
            .append_pair("sslkey", key.to_str().expect("UTF-8 path"));
        let connection = PgConnection::connect(url.as_str())
            .await
            .unwrap_or_else(|err| panic!("{kind:?}: {err}"));
        connection.close().await.expect("close");
        assert_eq!(front.completed(), 1, "{kind:?}");
    }
}

/// The process itself: its state pools and its listener each open connections
/// of their own from the URL.
#[tokio::test(flavor = "multi_thread")]
#[serial_test::parallel(world)]
async fn the_gateway_boots_on_a_verified_state_db_and_on_no_other() {
    let dir = TempDir::new().expect("tempdir");
    let ca = Ca::new();
    let trusted = ca.write_ca_file(Trusted::Signer, dir.path());
    let other = ca.write_ca_file(Trusted::Stranger, dir.path());
    let front = postgres_front(ca.acceptor(Leaf::Valid), state_upstream()).await;

    let url = verified_state_url(front.port, &trusted);
    let yaml = service_only_yaml("boot-tls-db", TOKEN);
    let mut gateway = BinaryGateway::spawn(&yaml, &[("STATE_DB_URL", url.as_str())]);
    gateway.wait_listening().await;
    let ready = reqwest::get(format!("{}/readyz", gateway.base_url))
        .await
        .expect("readyz answers");
    assert_eq!(ready.status(), 200);
    drop(gateway);

    let url = verified_state_url(front.port, &other);
    let mut gateway = BinaryGateway::spawn(
        &service_only_yaml("boot-tls-bad", TOKEN),
        &[
            ("STATE_DB_URL", url.as_str()),
            ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "2"),
        ],
    );
    let status = gateway.wait_exit(Duration::from_secs(45)).await;
    let lines = gateway.lines().join("\n");
    assert!(
        !holds_password_of(&lines, &state_db_url()),
        "a log line holds the password"
    );
    assert!(!status.success(), "{lines}");
    // Not `database_unreachable`: the server answered, and was refused.
    assert!(lines.contains("database_tls_failed"), "{lines}");
}
