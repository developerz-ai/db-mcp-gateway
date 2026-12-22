//! Over HTTP/2, written and read frame by frame: a client that grants no
//! window, or little of it, is the one nothing else stops.

use tokio::io::AsyncRead;

use super::*;
use crate::exec::adapter::MAX_RESULT_BYTES;
use crate::exec::answer_memory::LARGEST_SENT_BYTES;
use crate::mcp::answer::AnswerText;
use crate::transport::bounds::MCP_TIMEOUT;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
/// END_STREAM and END_HEADERS.
const WHOLE_REQUEST: u8 = 0x5;

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut frame = length[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// `GET path`: `:method`, `:scheme` and the name `:path` from HPACK's static
/// table, the path as a literal.
fn get_over_h2(stream: u32, path: &str) -> Vec<u8> {
    let mut block = vec![0x82, 0x86, 0x04, u8::try_from(path.len()).unwrap()];
    block.extend(path.as_bytes());
    block.extend([0x41, 1, b'x']);
    frame(HEADERS, WHOLE_REQUEST, stream, &block)
}

/// The start of a connection that lets the server send nothing on a stream
/// until it is told how much.
fn hello_without_a_window() -> Vec<u8> {
    /// SETTINGS_INITIAL_WINDOW_SIZE: 0.
    const NO_WINDOW: [u8; 6] = [0, 4, 0, 0, 0, 0];
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(frame(SETTINGS, 0, 0, &NO_WINDOW));
    hello
}

/// [`deadlines`] for a test that has something to do before the stall is over,
/// which a loaded machine must not turn into it.
fn patient(wind_down: Duration) -> Deadlines {
    Deadlines {
        stall: 6 * STALL,
        ..deadlines(wind_down)
    }
}

/// The next frame's kind, stream and payload; `None` once closed.
async fn next_frame(stream: &mut (impl AsyncRead + Unpin)) -> Option<(u8, u32, Vec<u8>)> {
    let mut head = [0; 9];
    stream.read_exact(&mut head).await.ok()?;
    let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
    let mut payload = vec![0; length as usize];
    stream.read_exact(&mut payload).await.ok()?;
    let id = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
    Some((head[3], id, payload))
}

/// One stream of an HTTP/2 connection stops granting window. Its answer is
/// given back at the deadline, another caller's stream on the same connection
/// (a proxy shares them) still gets its answer, and then the connection ends.
#[tokio::test]
async fn a_stalled_http2_stream_gives_back_its_answer_and_harms_no_other() {
    let limiter = ConcurrencyLimiter::with_caps(16, 2);
    let server = serve_to(limiter, patient(6 * STALL), Some(caller())).await;
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let mut hello = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    hello.extend(frame(SETTINGS, 0, 0, &[]));
    // Window for the connection, none beyond the initial for stream 1.
    hello.extend(frame(WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes()));
    hello.extend(get_over_h2(1, "/large"));
    hello.extend(get_over_h2(3, "/waiting"));
    stream.write_all(&hello).await.unwrap();

    let mut sent = 0;
    loop {
        let (kind, id, payload) = within("GOAWAY", next_frame(&mut stream)).await.unwrap();
        match (kind, id) {
            (DATA, 1) => sent += payload.len(),
            (GOAWAY, _) => break,
            _ => {}
        }
    }
    assert!((1..LARGE).contains(&sent), "{sent} bytes sent");
    assert!(
        server.freed.load(Ordering::Acquire) > 0,
        "the answer is still held"
    );

    server.answer.notify_one();
    loop {
        let (kind, id, payload) = within("the other", next_frame(&mut stream)).await.unwrap();
        if (kind, id) == (DATA, 3) && !payload.is_empty() {
            assert_eq!(payload, b"late");
            break;
        }
    }
    while within("the end", next_frame(&mut stream)).await.is_some() {}
    within("the places back", until_admitted(server.addr)).await;
}

/// The other one may only just have been called, and its answer be the largest
/// there is, read as slowly as is allowed.
#[test]
fn a_connection_outlasts_the_slowest_other_answer_on_it() {
    let Deadlines {
        stall,
        bytes_per_second,
        wind_down,
    } = Deadlines::default();
    // Quotes alone, as many as their JSON, `\"` each, may be. Sent is `\\\"`.
    let mut largest = AnswerText::default();
    largest.push_value("\"".repeat(MAX_RESULT_BYTES / 2).into());
    let (sent, _) = largest.into_frames();
    assert!(sent <= LARGEST_SENT_BYTES, "{sent}");
    let read = Duration::from_secs(sent as u64 / u64::from(bytes_per_second));
    assert!(wind_down > MCP_TIMEOUT + stall + read, "{wind_down:?}");
}

/// The login routes have no caller to hold an answer against. With their one
/// place kept for an answer nobody reads, nobody could log in. What the client
/// has, its connection, ends all the same.
#[tokio::test]
async fn an_unread_answer_keeps_nobody_from_logging_in() {
    let limiter = ConcurrencyLimiter::unauthenticated(8);
    let server = serve_to(limiter, patient(Duration::ZERO), None).await;
    let mut stream = unread_over_h2(&server, "/small").await;
    let (_, head, _) = within("another client", ask(server.addr, "/small")).await;
    assert_eq!(status(&head), StatusCode::OK, "{head}");
    while within("the end", next_frame(&mut stream)).await.is_some() {}
}

/// So does that of a client which reads no answer of a route without a
/// limiter, or no refusal: everybody may ask for those.
#[tokio::test]
async fn an_unread_answer_of_an_open_route_ends_its_connection() {
    let server = serve(Duration::ZERO).await;
    let mut stream = unread_over_h2(&server, "/open").await;
    while within("the end", next_frame(&mut stream)).await.is_some() {}
}

/// A connection with an answer to `path` on it that may not be sent.
async fn unread_over_h2(server: &Server, path: &str) -> TcpStream {
    let mut stream = TcpStream::connect(server.addr).await.unwrap();
    let mut hello = hello_without_a_window();
    hello.extend(get_over_h2(1, path));
    stream.write_all(&hello).await.unwrap();
    // Its headers are out, and the rest may not follow.
    loop {
        let (kind, id, _) = within("headers", next_frame(&mut stream)).await.unwrap();
        assert_ne!(kind, DATA, "there is no window");
        if (kind, id) == (HEADERS, 1) {
            return stream;
        }
    }
}

/// Never a whole stall without a frame, and the answer would still be here
/// after 32 s, at the real deadlines after hours.
#[tokio::test]
async fn a_reader_that_takes_a_frame_now_and_then_is_cut_off() {
    let deadlines = patient(Duration::from_millis(100));
    let limiter = ConcurrencyLimiter::with_caps(16, 2);
    let server = serve_to(limiter, deadlines, Some(caller())).await;
    let stream = TcpStream::connect(server.addr).await.unwrap();
    let (mut from_server, mut to_server) = stream.into_split();
    let mut hello = hello_without_a_window();
    hello.extend(frame(WINDOW_UPDATE, 0, 0, &(1u32 << 30).to_be_bytes()));
    hello.extend(get_over_h2(1, "/large"));
    to_server.write_all(&hello).await.unwrap();
    let grants = tokio::spawn(async move {
        let one_frame = u32::try_from(FRAME_BYTES).unwrap().to_be_bytes();
        let grant = frame(WINDOW_UPDATE, 0, 1, &one_frame);
        while to_server.write_all(&grant).await.is_ok() {
            tokio::time::sleep(STALL / 2).await;
        }
    });

    let started = Instant::now();
    let mut sent = 0;
    loop {
        match within("the end", next_frame(&mut from_server)).await {
            Some((DATA, 1, payload)) => sent += payload.len(),
            Some((GOAWAY, ..)) | None => break,
            Some(_) => {}
        }
    }
    assert!(sent >= 2 * FRAME_BYTES, "{sent} bytes: cut off too early");
    assert!(started.elapsed() > deadlines.stall, "not for its average");
    within("the place back", until_admitted(server.addr)).await;
    assert_eq!(server.freed.load(Ordering::Acquire), 1);
    grants.abort();
}
