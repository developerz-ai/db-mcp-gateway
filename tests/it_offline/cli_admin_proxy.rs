//! A loopback `http://` gateway is reached directly: an `HTTP_PROXY` in the
//! environment must never receive the admin bearer in plaintext.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::cli_check::gateway;

/// Answer every connection to `listener` with an empty JSON list. The count
/// goes up before the answer goes out, so once a client has finished it says
/// whether that client came here.
fn answering(listener: TcpListener) -> Arc<AtomicUsize> {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            count.fetch_add(1, Ordering::SeqCst);
            let mut stream = stream.expect("accept");
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n[]",
            );
        }
    });
    hits
}

#[test]
fn a_loopback_http_gateway_bypasses_the_environment_proxy() {
    assert_proxy_bypassed("http");
}

/// URL schemes are case-insensitive: `HTTP://` parses as plain `http`.
#[test]
fn an_uppercase_http_scheme_bypasses_the_environment_proxy() {
    assert_proxy_bypassed("HTTP");
}

fn assert_proxy_bypassed(scheme: &str) {
    let gw = TcpListener::bind("127.0.0.1:0").expect("gateway listener");
    let proxy = TcpListener::bind("127.0.0.1:0").expect("proxy listener");
    let gw_url = format!("{scheme}://127.0.0.1:{}", gw.local_addr().unwrap().port());
    let proxy_url = format!("http://127.0.0.1:{}", proxy.local_addr().unwrap().port());

    let dir = tempfile::tempdir().expect("tempdir");
    let session = dir.path().join("session.json");
    fs::write(
        &session,
        format!(r#"{{"url":"{gw_url}","access_token":"not-a-real-bearer"}}"#),
    )
    .expect("session file");
    fs::set_permissions(&session, fs::Permissions::from_mode(0o600)).expect("0600");

    let gw_hits = answering(gw);
    let proxy_hits = answering(proxy);
    let session = session.to_str().expect("utf-8 path");
    let output = gateway(
        &["grants", "list", "--token-file", session],
        &[
            ("HTTP_PROXY", &proxy_url),
            ("http_proxy", &proxy_url),
            ("ALL_PROXY", &proxy_url),
            ("NO_PROXY", ""),
        ],
    );

    let hits = (
        gw_hits.load(Ordering::SeqCst),
        proxy_hits.load(Ordering::SeqCst),
    );
    assert_eq!(
        hits,
        (1, 0),
        "(gateway, proxy) requests for {gw_url}: the CLI must reach the loopback gateway and \
         never the environment proxy; {output:?}"
    );
}
