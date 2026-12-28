//! What a connection is given: every write at once, and only so long to do
//! nothing. `heads` has the limits on the head of a request.

#[path = "serve_head_tests.rs"]
mod heads;

use std::sync::Arc;

use axum::routing::get;
use axum_server::accept::Accept;
use db_mcp_gateway::transport::{MCP_TIMEOUT, tls::install_crypto_provider};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use super::*;

const REQUEST: &str = "GET / HTTP/1.1\r\nHost: gateway\r\n\r\n";
/// Far past every bound a test sets.
const DEADLINE: Duration = Duration::from_secs(60);

/// A listener for a server, and a connection of a client to it: both ends.
async fn connection() -> (std::net::TcpListener, TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("has an address");
    let client = TcpStream::connect(addr).await.expect("connects");
    let (accepted, _) = listener.accept().await.expect("accepts");
    assert!(!accepted.nodelay().expect("reads"), "set by the system");
    (listener.into_std().expect("std"), client, accepted)
}

#[tokio::test]
async fn plain_connections_send_every_write_at_once() {
    let (listener, _client, accepted) = connection().await;
    let server = http(listener).expect("server");
    let (stream, ()) = server.get_ref().accept(accepted, ()).await.expect("taken");
    assert!(stream.nodelay().expect("reads"));
}

#[tokio::test]
async fn tls_connections_send_every_write_at_once() {
    install_crypto_provider();
    let key = rcgen::KeyPair::generate().expect("a key");
    let names = vec!["localhost".to_owned()];
    let cert = rcgen::CertificateParams::new(names).expect("parameters");
    let cert = cert.self_signed(&key).expect("a certificate");
    let pem = (cert.pem().into_bytes(), key.serialize_pem().into_bytes());
    let rustls = RustlsConfig::from_pem(pem.0, pem.1).await.expect("loads");
    let mut roots = RootCertStore::empty();
    roots.add(cert.der().clone()).expect("a root");
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();

    let (listener, client, accepted) = connection().await;
    let server = https(listener, rustls).expect("server");
    let name = "localhost".try_into().expect("a name");
    let (client, taken) = tokio::join!(
        TlsConnector::from(Arc::new(config)).connect(name, client),
        server.get_ref().accept(accepted, ()),
    );
    client.expect("a handshake");
    let (stream, _) = taken.expect("taken");
    assert!(stream.get_ref().0.nodelay().expect("reads"));
}

/// `app` served within `bounds` until the test ends.
async fn serve_within(bounds: IdleBounds, app: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("binds");
    let addr = listener.local_addr().expect("has an address");
    let server = http(listener.into_std().expect("std")).expect("server");
    tokio::spawn(bounded(server, bounds).serve(app.into_make_service()));
    addr
}

/// Send `text` and read until the server closes; `None` if it does not.
async fn reply(addr: SocketAddr, text: &str) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.expect("connects");
    stream.write_all(text.as_bytes()).await.expect("sends");
    let mut answer = String::new();
    let read = stream.read_to_string(&mut answer);
    match tokio::time::timeout(DEADLINE, read).await {
        Ok(read) => read.map(|_| answer).ok(),
        Err(_elapsed) => None,
    }
}

#[tokio::test]
async fn a_client_that_never_finishes_its_headers_is_dropped() {
    // Long enough for a request to arrive on a machine that is busy.
    let limit = Duration::from_secs(3);
    let bounds = IdleBounds {
        first_request: limit,
        next_request: limit,
        ..IDLE_BOUNDS
    };
    let app = axum::Router::new().route("/", get(|| async { "hi" }));
    let addr = serve_within(bounds, app).await;

    let clients = [
        (String::new(), 0),
        ("GET / HTTP/1.1\r\nHost: ga".to_owned(), 0),
        (REQUEST.to_owned(), 1),
        (format!("{REQUEST}GET / HTTP/1.1\r\nHost: ga"), 1),
    ];
    let dropped = clients.iter().map(|(sent, answers)| async move {
        let answer = reply(addr, sent).await;
        let answer = answer.unwrap_or_else(|| panic!("still open after {sent:?}"));
        let answered = answer.matches("200 OK").count();
        assert_eq!(answered, *answers, "{sent:?}: {answer}");
    });
    futures::future::join_all(dropped).await;
}

/// HTTP/2 frame types and flags, RFC 9113 §6.
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const ACK: u8 = 0x1;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;

/// An HTTP/2 client written frame by frame: no library leaves out the answer
/// to a ping.
struct H2Client {
    stream: TcpStream,
    answers_pings: bool,
    pings: u32,
    /// Kind and payload of every frame read.
    frames: Vec<(u8, Vec<u8>)>,
}

impl H2Client {
    async fn connect(addr: SocketAddr, answers_pings: bool) -> Self {
        let stream = TcpStream::connect(addr).await.expect("connects");
        let mut client = Self {
            stream,
            answers_pings,
            pings: 0,
            frames: Vec::new(),
        };
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        client.stream.write_all(preface).await.expect("sends");
        client.send(SETTINGS, 0, 0, &[]).await;
        client
    }

    async fn send(&mut self, kind: u8, flags: u8, stream: u32, payload: &[u8]) {
        let length = u32::try_from(payload.len()).expect("short").to_be_bytes();
        let mut frame = length[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        self.stream.write_all(&frame).await.expect("sends");
    }

    /// `GET path`: `:method`, `:scheme` and the names `:path` and `:authority`
    /// from HPACK's static table.
    async fn get(&mut self, stream: u32, path: &str) {
        let mut block = vec![0x82, 0x86, 0x04, u8::try_from(path.len()).expect("short")];
        block.extend(path.as_bytes());
        block.extend([0x41, 1, b'x']);
        let whole = END_STREAM | END_HEADERS;
        self.send(HEADERS, whole, stream, &block).await;
    }

    /// Read until the answer on `stream` has ended; `false` if the server
    /// closes the connection before.
    async fn reads_answer(&mut self, stream: u32) -> bool {
        let read = async {
            loop {
                let mut head = [0; 9];
                if self.stream.read_exact(&mut head).await.is_err() {
                    return false;
                }
                let [_, a, b, kind, flags, id @ ..] = head;
                let mut payload = vec![0; usize::from(u16::from_be_bytes([a, b]))];
                if self.stream.read_exact(&mut payload).await.is_err() {
                    return false;
                }
                self.frames.push((kind, payload.clone()));
                if kind == PING && flags & ACK == 0 {
                    self.pings += 1;
                    if self.answers_pings {
                        self.send(PING, ACK, 0, &payload).await;
                    }
                } else if u32::from_be_bytes(id) == stream && flags & END_STREAM != 0 {
                    return true;
                }
            }
        };
        let read = tokio::time::timeout(DEADLINE, read).await;
        read.expect("neither an answer nor the end")
    }
}

/// The host of an idle client can vanish without a word: nothing but an
/// unanswered ping tells. A client that waits longer than both bounds for its
/// answer is there all the same, and gets it.
#[tokio::test]
async fn an_http2_client_is_dropped_once_it_leaves_a_ping_unanswered() {
    let bounds = IdleBounds {
        ping_after: Duration::from_millis(200),
        pong_within: Duration::from_secs(3),
        ..IDLE_BOUNDS
    };
    let long = bounds.ping_after + bounds.pong_within + Duration::from_secs(1);
    let app = axum::Router::new()
        .route("/", get(|| async { "hi" }))
        .route(
            "/long",
            get(move || async move {
                tokio::time::sleep(long).await;
                "late"
            }),
        );
    let addr = serve_within(bounds, app).await;
    let mut there = H2Client::connect(addr, true).await;
    let mut gone = H2Client::connect(addr, false).await;
    there.get(1, "/long").await;
    gone.get(1, "/").await;
    assert!(gone.reads_answer(1).await, "its one request is answered");

    // Stream 3 is never asked for: what ends the read is the server.
    let (still_open, answered) = tokio::join!(gone.reads_answer(3), there.reads_answer(1));
    assert!(!still_open);
    assert_eq!(gone.pings, 1);
    assert!(answered, "a long call was cut short");
    assert!(there.pings > 0, "never asked whether it is there");
    there.get(3, "/").await;
    assert!(there.reads_answer(3).await, "dropped although it answers");
}

/// The drain must outlast the slowest `/mcp` request or SIGTERM loses its
/// outcome audit row.
#[test]
fn drain_window_outlasts_the_mcp_request_timeout() {
    assert!(
        DRAIN_WINDOW > MCP_TIMEOUT,
        "{DRAIN_WINDOW:?} <= {MCP_TIMEOUT:?}"
    );
}
