//! Against a real listener: what matters here is what hyper and the kernel do
//! with an answer nobody reads.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::http::{Method, StatusCode};
use axum::middleware::{self, Next};
use axum::routing::get;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

use super::*;
use crate::auth::{Identity, IdentityKind, SessionId};
use crate::transport::limit::{ConcurrencyLimiter, enforce};

#[path = "write_out_h2_tests.rs"]
mod over_h2;

/// More than the kernel buffers of both ends of a loopback connection hold.
const LARGE: usize = 8 * 1024 * 1024;
const STALL: Duration = Duration::from_millis(500);
/// How long anything the tests wait for may take on a loaded machine.
const PATIENCE: Duration = Duration::from_secs(20);

/// A large buffer that counts itself once its memory is given back.
struct Watched(Vec<u8>, Arc<AtomicUsize>);

impl AsRef<[u8]> for Watched {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Watched {
    fn drop(&mut self) {
        self.1.fetch_add(1, Ordering::Release);
    }
}

struct Server {
    addr: SocketAddr,
    /// The answers of `/large` that have been given back.
    freed: Arc<AtomicUsize>,
    /// Lets `/waiting` answer.
    answer: Arc<Notify>,
}

fn deadlines(wind_down: Duration) -> Deadlines {
    Deadlines {
        stall: STALL,
        bytes_per_second: 1024 * 1024,
        wind_down,
    }
}

/// [`serve_to`] one caller with two places.
async fn serve(wind_down: Duration) -> Server {
    let limiter = ConcurrencyLimiter::with_caps(16, 2);
    serve_to(limiter, deadlines(wind_down), Some(caller())).await
}

/// `/large`, `/small` and `/waiting`, for `caller` or for anybody, and
/// `/open`, which no limiter sees.
async fn serve_to(
    limiter: ConcurrencyLimiter,
    deadlines: Deadlines,
    caller: Option<Identity>,
) -> Server {
    let limiter = Arc::new(limiter.with_deadlines(deadlines));
    let (freed, answer) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
    let (flag, gate) = (freed.clone(), answer.clone());
    let large = move || async move { Bytes::from_owner(Watched(vec![b'x'; LARGE], flag)) };
    let waiting = move || async move {
        gate.notified().await;
        "late"
    };
    let app = Router::new()
        .route("/large", get(large))
        .route("/small", get(async || "small"))
        .route("/waiting", get(waiting))
        .route_layer(middleware::from_fn_with_state(limiter, enforce))
        .route("/open", get(async || "open"))
        .layer(middleware::from_fn_with_state(deadlines, cut_off_unread))
        .layer(middleware::from_fn(move |mut req: Request, next: Next| {
            if let Some(caller) = &caller {
                req.extensions_mut().insert(caller.clone());
            }
            next.run(req)
        }));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = axum_server::from_tcp(listener).unwrap();
    tokio::spawn(server.serve(app.into_make_service()));
    Server {
        addr,
        freed,
        answer,
    }
}

fn caller() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "reader".into(),
        user_email: "reader@example.com".into(),
        groups: Vec::new(),
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    }
}

async fn within<F: Future>(what: &str, wait: F) -> F::Output {
    timeout(PATIENCE, wait)
        .await
        .unwrap_or_else(|_| panic!("{what} within {PATIENCE:?}"))
}

/// Send one HTTP/1.1 request and read its headers, not a byte more than one
/// read brings with them.
async fn ask(addr: SocketAddr, path: &str) -> (TcpStream, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!("{} {path} HTTP/1.1\r\nhost: x\r\n\r\n", Method::GET);
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut read = Vec::new();
    loop {
        let mut some = [0; 1024];
        let n = stream.read(&mut some).await.unwrap();
        assert!(n > 0, "closed before its headers were sent");
        read.extend_from_slice(&some[..n]);
        if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = read.split_off(end + 4);
            return (stream, String::from_utf8(read).unwrap(), body);
        }
    }
}

fn status(head: &str) -> StatusCode {
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

async fn until_admitted(addr: SocketAddr) {
    while status(&ask(addr, "/small").await.1) != StatusCode::OK {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The hole this closes: an answer counted against nobody from the moment
/// its handler returned, so one caller could pile up any number unread.
#[tokio::test]
async fn unread_answers_keep_their_places_until_their_sockets_are_closed() {
    let server = serve(PATIENCE).await;
    let (first, head, _) = within("headers", ask(server.addr, "/large")).await;
    assert_eq!(status(&head), StatusCode::OK);
    assert!(head.contains(&format!("content-length: {LARGE}")), "{head}");
    let (second, _, _) = within("headers", ask(server.addr, "/large")).await;

    let (_, head, _) = within("a refusal", ask(server.addr, "/small")).await;
    assert_eq!(status(&head), StatusCode::TOO_MANY_REQUESTS, "{head}");
    assert!(head.contains("retry-after: 1"), "{head}");

    // Both: one that has not been given up yet would be served to a client
    // that reads on.
    let both_cut = async {
        while server.freed.load(Ordering::Acquire) < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    within("both given up", both_cut).await;
    within("the places back", until_admitted(server.addr)).await;
    for mut stalled in [first, second] {
        let mut rest = Vec::new();
        // The kernel's share of the answer, then the end or a reset.
        let _ = within("the end", stalled.read_to_end(&mut rest)).await;
        assert!(rest.len() < LARGE, "the answer was cut short");
    }
}

/// Reads for several times the stall deadline, and gets every byte.
#[tokio::test]
async fn a_slow_reader_is_not_cut_off() {
    let server = serve(PATIENCE).await;
    let (mut stream, _, body) = within("headers", ask(server.addr, "/large")).await;
    let started = Instant::now();
    let mut left = LARGE - body.len();
    let mut some = vec![0; LARGE / 16];
    while left > 0 {
        let want = left.min(some.len());
        within("more", stream.read_exact(&mut some[..want]))
            .await
            .unwrap();
        left -= want;
        tokio::time::sleep(STALL / 4).await;
    }
    assert!(started.elapsed() > 2 * STALL, "too fast to prove anything");
}

#[tokio::test]
async fn an_answer_read_or_abandoned_gives_its_place_back() {
    let server = serve(PATIENCE).await;
    for _ in 0..8 {
        let (_, head, _) = within("small", ask(server.addr, "/small")).await;
        assert_eq!(status(&head), StatusCode::OK);
        // Hung up on, headers read.
        drop(within("large", ask(server.addr, "/large")).await);
        within("the place back", until_admitted(server.addr)).await;
    }
}

/// Outside axum-server there is no connection to close: the place still comes
/// back.
#[tokio::test]
async fn without_a_connection_handle_the_place_comes_back_at_the_deadline() {
    let held = Arc::new(Semaphore::new(1));
    let permit = held.clone().try_acquire_owned().unwrap();
    let request = Request::new(Body::empty());
    let deadlines = Deadlines {
        stall: Duration::from_millis(20),
        ..deadlines(PATIENCE)
    };
    let response = hold(
        Response::new(Body::from(vec![b'x'; LARGE])),
        Held {
            request: InFlight::new(permit),
            memory: None,
        },
        Connection::of(&request),
        deadlines,
    );
    assert_eq!(held.available_permits(), 0);
    let _back = within("the place", held.acquire()).await.unwrap();
    let body = axum::body::to_bytes(response.into_body(), LARGE).await;
    assert!(body.is_err(), "a cut answer must not look whole");
}

#[tokio::test]
async fn an_answer_without_a_body_holds_nothing() {
    let held = Arc::new(Semaphore::new(1));
    let permit = held.clone().try_acquire_owned().unwrap();
    let request = Request::new(Body::empty());
    let _accepted = hold(
        Response::new(Body::empty()),
        Held {
            request: InFlight::new(permit),
            memory: None,
        },
        Connection::of(&request),
        Deadlines::default(),
    );
    assert_eq!(held.available_permits(), 1);
}
