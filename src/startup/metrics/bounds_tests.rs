//! This port asks nobody who they are, so its connections are held to the
//! public port's limits (`startup::serve`, `transport::write_out`).

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;

/// A client of a listener with these `deadlines`.
async fn client(deadlines: ReadDeadlines) -> TcpStream {
    let handle = builder().expect("builder").build_recorder().handle();
    let bind = "127.0.0.1:0".parse().expect("addr");
    let probe = Box::leak(Box::default());
    let stop = CancellationToken::new();
    let addr = spawn_listener_with(bind, handle, probe, deadlines, stop).await;
    let client = TcpStream::connect(addr.expect("bind")).await;
    client.expect("connects")
}

#[tokio::test]
async fn the_listener_refuses_an_endless_head() {
    let mut client = client(ReadDeadlines::default()).await;
    let mut head = b"GET /healthz HTTP/1.1\r\nHost: x\r\nX: ".to_vec();
    head.resize(64 * 1024, b'a');
    client.write_all(&head).await.expect("sends");
    let mut answer = [0; 13];
    let read = tokio::time::timeout(Duration::from_secs(20), client.read_exact(&mut answer));
    read.await.expect("still waits for more").expect("reads");
    assert_eq!(&answer, b"HTTP/1.1 431 ");
}

#[tokio::test]
async fn an_answer_nobody_reads_ends_its_connection() {
    let mut client = client(ReadDeadlines {
        stall: Duration::from_millis(200),
        wind_down: Duration::ZERO,
        ..ReadDeadlines::default()
    })
    .await;
    // HTTP/2, frame by frame: settings with an initial window of 0, so that no
    // body may be sent, and `GET /healthz` as stream 1.
    let mut sent = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    sent.extend([0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0]);
    sent.extend([0, 0, 15, 1, 5, 0, 0, 0, 1, 0x82, 0x86, 0x04, 8]);
    sent.extend(b"/healthz\x41\x01x");
    client.write_all(&sent).await.expect("sends");

    let mut read = Vec::new();
    let end = client.read_to_end(&mut read);
    let end = tokio::time::timeout(Duration::from_secs(20), end).await;
    assert!(end.is_ok(), "still open");
    // The headers of its answer: `:status: 200`.
    let headers = [1, 4, 0, 0, 0, 1, 0x88];
    let answered = read.windows(headers.len()).any(|part| part == headers);
    assert!(answered, "never served: {read:?}");
}
