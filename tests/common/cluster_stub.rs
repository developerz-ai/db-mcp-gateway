//! A stand-in for a Kubernetes API server (and for Loki and Prometheus behind
//! it): HTTPS with a CA minted per test, canned answers, and a record of every
//! request. For what a real API server will not do on demand, fail and lie,
//! and for proving a refusal sent nothing. The tools' real behaviour is
//! tested against a real cluster in `tests/it_k8s/`.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::response::Response;
use axum_server::tls_rustls::RustlsConfig;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use serde_json::{Value, json};
use tempfile::TempDir;

/// The gateway's own token at the stub.
pub const GATEWAY_TOKEN: &str = "gateway-own-token-1";

#[derive(Debug, Clone)]
pub struct Seen {
    pub method: String,
    pub path: String,
    pub query: String,
    pub authorization: Option<String>,
    pub body: Value,
}

type Answer = dyn Fn(&Seen) -> (u16, Value) + Send + Sync;

pub struct ClusterStub {
    pub addr: SocketAddr,
    dir: TempDir,
    seen: Arc<Mutex<Vec<Seen>>>,
    pace: Arc<Pace>,
}

/// How long a delete takes, and how many ran at once at most.
#[derive(Default)]
struct Pace {
    delete_ms: AtomicU64,
    deleting: AtomicUsize,
    most: AtomicUsize,
}

impl ClusterStub {
    /// Serve `answer`. Discovery is answered here; a test that wants another
    /// one matches its path first by returning a status other than 404.
    pub async fn spawn(
        answer: impl Fn(&Seen) -> (u16, Value) + Send + Sync + 'static,
    ) -> ClusterStub {
        db_mcp_gateway::transport::tls::install_crypto_provider();
        let dir = TempDir::new().expect("tempdir");
        let (cert, key, ca) = pki();
        std::fs::write(dir.path().join("ca.pem"), ca).expect("write CA");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let answer: Arc<Answer> = Arc::new(answer);
        let log = Arc::clone(&seen);
        let pace = Arc::<Pace>::default();
        let paced = Arc::clone(&pace);
        let app = Router::new().fallback(move |request: Request| {
            let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
            let pace = Arc::clone(&paced);
            async move {
                if request.method() == "DELETE" {
                    let now = pace.deleting.fetch_add(1, Ordering::SeqCst) + 1;
                    pace.most.fetch_max(now, Ordering::SeqCst);
                    let ms = pace.delete_ms.load(Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    pace.deleting.fetch_sub(1, Ordering::SeqCst);
                }
                respond(request, &log, &*answer).await
            }
        });
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind stub");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("stub address");
        let tls = RustlsConfig::from_pem(cert.into_bytes(), key.into_bytes())
            .await
            .expect("stub TLS");
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, tls)
                .expect("stub listener")
                .serve(app.into_make_service())
                .await
        });
        let stub = ClusterStub {
            addr,
            dir,
            seen,
            pace,
        };
        stub.set_token(GATEWAY_TOKEN);
        stub
    }

    /// Replace the gateway's token file, as the kubelet rotates it.
    pub fn set_token(&self, token: &str) {
        std::fs::write(self.token_file(), format!("{token}\n")).expect("write token");
    }

    pub fn token_file(&self) -> PathBuf {
        self.dir.path().join("token")
    }

    pub fn ca_file(&self) -> PathBuf {
        self.dir.path().join("ca.pem")
    }

    /// A `servers:` entry for this stub; `extra` goes into its `kubernetes:`
    /// block, one key per line.
    pub fn server_yaml(&self, name: &str, extra: &[&str]) -> String {
        let extra: String = extra.iter().map(|line| format!("      {line}\n")).collect();
        format!(
            "  - name: {name}\n    kind: kubernetes\n    host: 127.0.0.1\n    port: {}\n    \
             kubernetes:\n      ca_file: {}\n      token_file: {}\n{extra}",
            self.addr.port(),
            self.ca_file().display(),
            self.token_file().display(),
        )
    }

    /// Make each delete take `ms`.
    pub fn slow_deletes(&self, ms: u64) {
        self.pace.delete_ms.store(ms, Ordering::SeqCst);
    }

    /// The most deletes that were under way at one moment.
    pub fn most_deletes_at_once(&self) -> usize {
        self.pace.most.load(Ordering::SeqCst)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// Every request that would have changed something.
    pub fn writes(&self) -> Vec<Seen> {
        let mut seen = self.seen();
        seen.retain(|s| s.method != "GET");
        seen
    }
}

async fn respond(request: Request, log: &Mutex<Vec<Seen>>, answer: &Answer) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1024 * 1024).await.expect("stub body");
    let seen = Seen {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or_default().to_owned(),
        authorization: parts
            .headers
            .get("authorization")
            .map(|v| v.to_str().unwrap().to_owned()),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    };
    let (mut status, mut value) = answer(&seen);
    if status == 404
        && let Some(found) = discovery(&seen.path)
    {
        (status, value) = (200, found);
    }
    log.lock().unwrap().push(seen);
    // A string is a raw body (a container log, or garbage).
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    let mut response = Response::new(Body::from(text));
    *response.status_mut() = status.try_into().expect("status");
    if let Some(to) = value["location"].as_str() {
        let headers = response.headers_mut();
        headers.insert("location", to.parse().expect("location"));
    }
    response
}

fn discovery(path: &str) -> Option<Value> {
    let resources = match path {
        "/api/v1" => json!([
            { "name": "pods", "kind": "Pod", "namespaced": true },
            { "name": "pods/log", "kind": "Pod", "namespaced": true },
            { "name": "secrets", "kind": "Secret", "namespaced": true },
            { "name": "configmaps", "kind": "ConfigMap", "namespaced": true },
            { "name": "nodes", "kind": "Node", "namespaced": false },
            { "name": "namespaces", "kind": "Namespace", "namespaced": false },
        ]),
        "/apis/apps/v1" => json!([
            { "name": "deployments", "kind": "Deployment", "namespaced": true },
        ]),
        _ => return None,
    };
    Some(json!({ "kind": "APIResourceList", "resources": resources }))
}

/// A leaf for 127.0.0.1 and the CA that signed it, as PEM: cert, key, CA.
fn pki() -> (String, String, String) {
    let ca_key = KeyPair::generate().expect("CA key");
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(ca_params, ca_key).expect("CA cert");
    let key = KeyPair::generate().expect("leaf key");
    let leaf = CertificateParams::new(vec!["127.0.0.1".to_string()])
        .expect("leaf params")
        .signed_by(&key, &ca)
        .expect("leaf cert");
    (leaf.pem(), key.serialize_pem(), ca.pem())
}

/// A Kubernetes `Status` refusal whose message quotes `text`, as the API
/// server's do.
pub fn status(code: u16, text: &str) -> (u16, Value) {
    (
        code,
        json!({ "kind": "Status", "status": "Failure", "message": text, "code": code }),
    )
}
