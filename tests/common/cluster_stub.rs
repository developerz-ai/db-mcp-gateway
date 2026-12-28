//! A stand-in for a Kubernetes API server (and for Loki and Prometheus behind
//! it): HTTPS with a CA minted per test, canned answers, and a record of every
//! request. For what a real API server will not do on demand, fail and lie,
//! and for proving a refusal sent nothing. The tools' real behaviour is
//! tested against a real cluster in `tests/it_k8s/`.

use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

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
    /// `X-Scope-OrgID`, as Loki and Mimir read it.
    pub tenant: Option<String>,
    pub accept: String,
    pub body: Value,
}

/// The status of an answer that never comes.
pub const SILENCE: u16 = 0;

type Answer = dyn Fn(&Seen) -> (u16, Value) + Send + Sync;

pub struct ClusterStub {
    pub addr: SocketAddr,
    dir: TempDir,
    seen: Arc<Mutex<Vec<Seen>>>,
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
        let app = Router::new().fallback(move |request: Request| {
            let (log, answer) = (Arc::clone(&log), Arc::clone(&answer));
            async move { respond(request, &log, &*answer).await }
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
        let stub = ClusterStub { addr, dir, seen };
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
    let header = |name: &str| {
        let value = parts.headers.get(name)?;
        Some(value.to_str().expect("ASCII header").to_owned())
    };
    let seen = Seen {
        method: parts.method.to_string(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().unwrap_or_default().to_owned(),
        authorization: header("authorization"),
        tenant: header("x-scope-orgid"),
        accept: header("accept").unwrap_or_default(),
        body: serde_json::from_slice(&body).unwrap_or(Value::Null),
    };
    let (mut status, mut value) = answer(&seen);
    if status == 404
        && let Some(found) = discovery(&seen.path)
    {
        (status, value) = (200, found);
    }
    log.lock().unwrap().push(seen);
    if status == SILENCE {
        std::future::pending::<()>().await;
    }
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

/// `log` as a kubelet gives it for the query of `seen` (k8s 1.34 on
/// containerd, `tests/it_k8s/read.rs`): it goes back `tailLines` from the end,
/// where a line of more than 16 KiB counts once for each 16 KiB, and writes
/// from there on until `limitBytes`, so the byte limit drops the end.
pub fn container_log(seen: &Seen, log: &str) -> (u16, Value) {
    const PART_BYTES: usize = 16 * 1024;
    let param = |name: &str| -> Option<usize> {
        let mut pairs = url::form_urlencoded::parse(seen.query.as_bytes());
        let (_, value) = pairs.find(|(key, _)| key == name)?;
        Some(value.parse().expect("a number"))
    };
    let mut parts = Vec::new();
    for line in log.split_inclusive('\n') {
        let bytes = line.as_bytes().chunks(PART_BYTES);
        parts.extend(bytes.map(|part| std::str::from_utf8(part).expect("ASCII")));
    }
    let tail = param("tailLines").unwrap_or(parts.len());
    let mut text = parts[parts.len().saturating_sub(tail)..].concat();
    text.truncate(param("limitBytes").unwrap_or(text.len()));
    (200, text.into())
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
