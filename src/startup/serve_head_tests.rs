//! How much the head of a request may take, what becomes of one that never
//! ends over HTTP/2, and the log line of a listener that cannot accept.

use super::*;

const CONTINUATION: u8 = 9;
/// Settings, RFC 9113 §6.5.2.
const MAX_CONCURRENT_STREAMS: u16 = 3;
const MAX_HEADER_LIST_SIZE: u16 = 6;

/// `GET /`, as in [`H2Client::get`].
const GET: [u8; 6] = [0x82, 0x86, 0x84, 0x41, 1, b'x'];

impl H2Client {
    /// `GET /` with an `authorization` of `length` bytes.
    async fn get_with_token(&mut self, stream: u32, length: usize) {
        let mut block = GET.to_vec();
        // Its name is number 23 of the static table: 15 and 8. The length goes
        // in groups of seven bits after the first 127.
        block.extend([0x0f, 8, 0x7f]);
        let mut rest = length - 0x7f;
        while rest >= 0x80 {
            block.push(0x80 | u8::try_from(rest % 0x80).expect("seven bits"));
            rest /= 0x80;
        }
        block.push(u8::try_from(rest).expect("seven bits"));
        block.extend(vec![b'a'; length]);
        // The largest frame a server takes unless it says otherwise.
        let mut kind = HEADERS;
        for part in block.chunks(16 * 1024) {
            self.send(kind, END_STREAM * u8::from(kind == HEADERS), stream, part)
                .await;
            kind = CONTINUATION;
        }
        self.send(CONTINUATION, END_HEADERS, stream, &[]).await;
    }

    /// Whether the last answer began with `:status: 200`, number 8 of the
    /// static table.
    fn was_served(&self) -> bool {
        let last = self.frames.iter().rfind(|(kind, _)| *kind == HEADERS);
        last.is_some_and(|(_, block)| block.first() == Some(&0x88))
    }

    fn setting(&self, id: u16) -> Option<u32> {
        let sent = self.frames.iter().filter(|(kind, _)| *kind == SETTINGS);
        sent.flat_map(|(_, payload)| payload.as_chunks::<6>().0)
            .filter(|[a, b, ..]| u16::from_be_bytes([*a, *b]) == id)
            .map(|&[_, _, c, d, e, f]| u32::from_be_bytes([c, d, e, f]))
            .next_back()
    }
}

#[tokio::test]
async fn a_head_may_hold_a_large_token_and_no_more_than_the_limit() {
    let token =
        |headers: axum::http::HeaderMap| async move { headers["authorization"].len().to_string() };
    let app = axum::Router::new().route("/", get(token));
    let addr = serve_within(IDLE_BOUNDS, app).await;
    let with_token = |length| {
        let token = "a".repeat(length);
        format!("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: {token}")
    };

    let large = 24 * 1024;
    let answer = reply(addr, &format!("{}\r\n\r\n", with_token(large))).await;
    let answer = answer.expect("answered");
    assert!(answer.ends_with(&large.to_string()), "{answer}");
    // Exactly the limit and not at its end: hyper has read all of it, so
    // closing does not reset the connection before the answer is read.
    let mut endless = with_token(HEAD_BYTES);
    endless.truncate(HEAD_BYTES);
    let answer = reply(addr, &endless).await.expect("answered");
    assert!(answer.starts_with("HTTP/1.1 431 "), "{answer}");

    let mut client = H2Client::connect(addr, true).await;
    client.get_with_token(1, large).await;
    assert!(client.reads_answer(1).await && client.was_served());
    let limit = usize::try_from(HTTP2_HEAD_BYTES).expect("fits");
    client.get_with_token(3, limit).await;
    assert!(client.reads_answer(3).await && !client.was_served());
    // Each stream can hold a head: all of them no more than by hyper's defaults.
    let streams = client.setting(MAX_CONCURRENT_STREAMS).expect("bounded");
    let bytes = client.setting(MAX_HEADER_LIST_SIZE).expect("bounded");
    assert!(streams * bytes <= 200 * 16 * 1024, "{streams} * {bytes}");
}

/// In HTTP/2 nothing may come between the frames of a head, so the client
/// cannot answer the ping before it is done.
#[tokio::test]
async fn an_unfinished_http2_head_ends_with_the_ping() {
    let bounds = IdleBounds {
        ping_after: Duration::from_millis(200),
        pong_within: Duration::from_secs(3),
        ..IDLE_BOUNDS
    };
    let app = axum::Router::new().route("/", get(|| async { "hi" }));
    let addr = serve_within(bounds, app).await;
    let mut client = H2Client::connect(addr, true).await;
    client.get(1, "/").await;
    assert!(client.reads_answer(1).await);
    client.send(HEADERS, END_STREAM, 3, &GET).await;
    assert!(!client.reads_answer(3).await);
}

/// One line a minute, however often the listener fails.
#[test]
fn the_listeners_own_errors_are_logged_once_a_minute_with_their_number() {
    let throttle = Throttle::new(Duration::from_secs(60));
    let at = |seconds| throttle.start + Duration::from_secs(seconds);
    assert_eq!(throttle.count(at(5)), Some(1), "the first one at once");
    assert_eq!(throttle.count(at(6)), None);
    assert_eq!(throttle.count(at(64)), None);
    assert_eq!(throttle.count(at(65)), Some(3), "itself and the two before");
    assert_eq!(throttle.count(at(66)), None);
    assert_eq!(throttle.count(at(1000)), Some(2));
}
