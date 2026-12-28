//! A `kind: redis` target whose certificate and `tls_ca_file` are rotated in
//! place answers again without a restart. The adapter reads the CA file when
//! it opens, so a certificate the client refuses is what makes the registry
//! open another; a target that is merely down is not.
//!
//! The dev Redis speaks no TLS, so an in-process TLS front stands before it.
//! The handshake, the ACL login and the read are the real ones.
//!
//! Audit assertion intentionally skipped: these drive the adapter registry
//! directly, never the tool-dispatch path that writes audit rows.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::PrivatePkcs8KeyDer;
use serde_json::json;
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

use crate::common::ports::reserve_port;
use crate::common::redis_target::{Flavor, TARGET_HOST, database, ensure_read_user, server};
use db_mcp_gateway::config::{Server, Tls};
use db_mcp_gateway::exec::{Access, AdapterRegistry, DbAdapter, ExecError, ExecQuery};

/// The address the certificates are minted for.
const HOST: &str = "127.0.0.1";

/// A self-signed certificate for [`HOST`]: the server's side of it, and the
/// PEM a client trusts it by.
fn certificate() -> (TlsAcceptor, String) {
    let minted = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).expect("certificate");
    let key = PrivatePkcs8KeyDer::from(minted.signing_key.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![minted.cert.der().clone()], key.into())
        .expect("server config");
    (TlsAcceptor::from(Arc::new(config)), minted.cert.pem())
}

/// TLS on a free port in front of the dev Redis, with whatever certificate
/// `current` holds. A change of certificate closes the open connections, as
/// the restart that loads one does.
async fn tls_front(current: watch::Receiver<TlsAcceptor>) -> u16 {
    let listener = TcpListener::bind((HOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let mut current = current.clone();
            let acceptor = current.borrow_and_update().clone();
            tokio::spawn(async move {
                let Ok(mut client) = acceptor.accept(client).await else {
                    return;
                };
                let upstream = (TARGET_HOST, Flavor::Redis.port());
                let mut upstream = TcpStream::connect(upstream).await.expect("dev redis");
                tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut client, &mut upstream) => {}
                    _ = current.changed() => {}
                }
            });
        }
    });
    port
}

/// Give the front `next` to serve, and wait until it has dropped every
/// session of the certificate before: until then one may still answer. Each
/// session holds a receiver for as long as it lives; the listener's is the
/// one left.
async fn rotate_to(certificate: &watch::Sender<TlsAcceptor>, next: TlsAcceptor) {
    certificate.send(next).expect("the front is up");
    let deadline = Instant::now() + Duration::from_secs(5);
    while certificate.receiver_count() > 1 {
        assert!(Instant::now() < deadline, "a session outlived its front");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The dev Redis as reached on `port`, verified against `ca`.
fn tls_server(port: u16, ca: PathBuf) -> Server {
    Server {
        host: HOST.to_owned(),
        port,
        tls: Tls::VerifyFull,
        tls_ca_file: Some(ca),
        ..server(Flavor::Redis)
    }
}

/// One tool call's worth: the adapter from the registry, one read on it.
async fn call(
    registry: &AdapterRegistry,
    server: &Server,
) -> (Arc<dyn DbAdapter>, Result<serde_json::Value, ExecError>) {
    let adapter = registry
        .get_or_open(server, &database())
        .await
        .expect("the client builds without connecting");
    let answer = adapter
        .execute(ExecQuery {
            sql: r#"["EXISTS","gw:no-such-key"]"#,
            binds: &[],
            statement_timeout_ms: Some(5_000),
            row_limit: 1,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: uuid::Uuid::new_v4(),
        })
        .await
        .map(|result| json!(result.rows));
    (adapter, answer)
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_rotated_ca_file_is_read_without_a_restart() {
    db_mcp_gateway::transport::tls::install_crypto_provider();
    ensure_read_user(Flavor::Redis).await;
    let dir = TempDir::new().expect("tempdir");
    let ca = dir.path().join("ca.pem");
    let (first, first_pem) = certificate();
    std::fs::write(&ca, first_pem).expect("write CA");
    let (rotate, current) = watch::channel(first);
    let server = tls_server(tls_front(current).await, ca.clone());
    let registry = AdapterRegistry::new();

    let (_, before) = call(&registry, &server).await;
    assert_eq!(before.expect("trusted certificate"), json!([[0]]));

    // The server rotates first: until the file follows, every call is
    // refused, on the pooled connection it closed and on new ones.
    let (second, second_pem) = certificate();
    rotate_to(&rotate, second).await;
    for attempt in 1..=2 {
        let (_, refused) = call(&registry, &server).await;
        assert!(
            refused.is_err(),
            "untrusted certificate, call {attempt}: {refused:?}"
        );
    }

    std::fs::write(&ca, second_pem).expect("rotate CA");
    let (_, after) = call(&registry, &server).await;
    assert_eq!(after.expect("the rotated CA is trusted"), json!([[0]]));

    // Both at once: the call that meets the new certificate may fail, the
    // one after it may not.
    let (third, third_pem) = certificate();
    std::fs::write(&ca, third_pem).expect("rotate CA");
    rotate_to(&rotate, third).await;
    let _ = call(&registry, &server).await;
    let (_, after) = call(&registry, &server).await;
    assert_eq!(after.expect("the rotated CA is trusted"), json!([[0]]));
}

/// Opening again resolves the password and drops the pool; for a target that
/// cannot be reached it would do so on every call and mend nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_target_that_is_down_keeps_its_adapter() {
    db_mcp_gateway::transport::tls::install_crypto_provider();
    let dir = TempDir::new().expect("tempdir");
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, certificate().1).expect("write CA");

    for (fault, port) in [
        ("connection refused", reserve_port()),
        ("hangs up in the handshake", answering(b"").await),
        ("speaks no TLS", answering(b"-ERR Protocol error\r\n").await),
    ] {
        let server = tls_server(port, ca.clone());
        let registry = AdapterRegistry::new();
        let (first, answer) = call(&registry, &server).await;
        assert!(
            matches!(answer, Err(ExecError::Unavailable)),
            "{fault}: {answer:?}"
        );
        let (second, _) = call(&registry, &server).await;
        assert!(Arc::ptr_eq(&first, &second), "{fault}: opened again");
    }
}

/// A listener that sends `greeting` and closes.
async fn answering(greeting: &'static [u8]) -> u16 {
    let listener = TcpListener::bind((HOST, 0)).await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let _ = client.write_all(greeting).await;
        }
    });
    port
}
