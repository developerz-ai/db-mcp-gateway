//! What a refusal is taken for, in the words Loki 3.5 and Prometheus 2.53 and
//! 3.5 use, and that nothing of those words is repeated.

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::exec::answer_memory::{AnswerBudget, Full};

const REFUSALS: [(&str, QueryFault); 18] = [
    (
        "parse error at line 1, col 17: syntax error: unexpected $end, expecting } or ,",
        QueryFault::Syntax(Some((1, 17))),
    ),
    (
        "parse error : error parsing regexp: missing closing ): `(`",
        QueryFault::Regex,
    ),
    (
        "parse error : queries require at least one regexp or equality matcher that does not have \
         an empty-compatible value. For instance, app=~\".*\" does not meet this requirement",
        QueryFault::EmptySelector,
    ),
    (
        "max entries limit per query exceeded, limit > max_entries_limit_per_query (99999 > 5000)",
        QueryFault::Lines,
    ),
    (
        "the query time range exceeds the limit (query length: 27777h46m44s, limit: 30d1h)",
        QueryFault::Range,
    ),
    (
        "maximum number of series (500) reached for a single query",
        QueryFault::TooMuch,
    ),
    (
        "maximum of series (500) reached for a single query",
        QueryFault::TooMuch,
    ),
    (
        "the query would read too many bytes (query: 9GB, limit: 1GB)",
        QueryFault::TooMuch,
    ),
    ("parse error : s3cr3t", QueryFault::Syntax(None)),
    (
        r#"{"status":"error","errorType":"bad_data","error":"invalid parameter \"query\": 1:4: parse error: unexpected end of input inside braces"}"#,
        QueryFault::Syntax(Some((1, 4))),
    ),
    (
        r#"{"error":"invalid parameter \"query\": 1:4: parse error: error parsing regexp: missing closing ): `(`"}"#,
        QueryFault::Regex,
    ),
    (
        r#"{"error":"invalid parameter \"query\": 1:1: parse error: vector selector must contain at least one non-empty matcher"}"#,
        QueryFault::EmptySelector,
    ),
    (
        r#"{"error" : "exceeded maximum resolution of 11,000 points per timeseries. Try decreasing the query resolution (?step=XX)"}"#,
        QueryFault::TooMuch,
    ),
    (
        r#"{"errorType":"execution","error":"found duplicate series for the match group {job=\"s3cr3t\"}"}"#,
        QueryFault::Unknown,
    ),
    // Cut off after what was read of it.
    (
        r#"{"status": "error", "errorType": "bad_data", "error": "invalid parameter \"query\": 1:4: parse error: unexpected s3cr3"#,
        QueryFault::Syntax(Some((1, 4))),
    ),
    // What a label says is no reason, nor is a place in it one in the query.
    (
        r#"{"errorType":"execution","error":"found duplicate series for the match group {job=\"parse error at line 7, col 3: \"}"}"#,
        QueryFault::Unknown,
    ),
    (
        r#"pipeline error: 'JSONParserErr' for series: '{app="parse error at line 7, col 3: "}'"#,
        QueryFault::Unknown,
    ),
    (
        "<html>s3cr3t.internal: Bad Request</html>",
        QueryFault::Unknown,
    ),
];

#[test]
fn a_refusal_is_told_in_the_gateways_own_words() {
    for (refusal, fault) in REFUSALS {
        assert_eq!(fault_of(refusal), fault, "{refusal}");
        assert!(!fault.to_string().contains("s3cr3t"));
    }
    let told = QueryFault::Syntax(Some((1, 17))).to_string();
    assert_eq!(told, "it does not parse at line 1, column 17");
}

#[test]
fn a_place_that_is_none_is_left_out() {
    for refusal in [
        "",
        "parse error at line x, col 1: a",
        "parse error at line 1",
        "a: parse error",
        "9999999999:1: parse error",
        ": parse error",
    ] {
        assert_eq!(place(refusal), None, "{refusal}");
    }
}

#[test]
fn an_endpoint_keeps_the_base_path() {
    let at = |base: &str| endpoint(&base.parse().unwrap(), "api/v1/query").to_string();
    assert_eq!(at("http://prom:9090"), "http://prom:9090/api/v1/query");
    assert_eq!(at("http://gw/prom/"), "http://gw/prom/api/v1/query");
}

/// A listener on this host and a client of it with `budget`.
async fn local(budget: Duration) -> (TcpListener, Backend) {
    crate::transport::tls::install_crypto_provider();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let target = KubernetesTarget {
        ca_file: "/ca".into(),
        ca: Vec::new(),
        token_file: "/token".into(),
        loki_url: None,
        loki_tenant: None,
        loki_selector: None,
        prometheus_url: None,
        prometheus_tenant: None,
        prometheus_selector: None,
        job_run: Vec::new(),
        mint_service_accounts: Vec::new(),
    };
    let backend = Backend::open(&target, &base.parse().unwrap(), None, budget).await;
    (listener, backend.unwrap())
}

/// Loki and Prometheus stop a query when its connection closes, so a call the
/// agent gave up on must close it.
#[tokio::test]
async fn a_dropped_call_closes_its_connection() {
    let (listener, backend) = local(Duration::from_secs(30)).await;
    let call = tokio::spawn(async move { backend.get("q", &[], 1024).await });
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut buffer = [0; 4096];
    assert!(stream.read(&mut buffer).await.unwrap() > 0);
    call.abort();
    let closed = async { while stream.read(&mut buffer).await.unwrap_or(0) > 0 {} };
    let closed = tokio::time::timeout(Duration::from_secs(5), closed).await;
    assert!(closed.is_ok(), "the connection stayed open");
}

/// The budget covers the body too: a backend that starts to answer and stalls
/// does not hold the call past it.
#[tokio::test]
async fn a_body_that_stalls_ends_with_the_budget() {
    // Counted from here on, so it has to last until the call has connected.
    let (listener, backend) = local(Duration::from_secs(2)).await;
    let started = Instant::now();
    let call = tokio::spawn(async move { backend.get("q", &[], 1024).await });
    let connected = tokio::time::timeout(Duration::from_secs(5), listener.accept());
    let (mut stream, _) = connected.await.expect("the call connects").unwrap();
    let head = b"HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\n{\"data\":";
    stream.write_all(head).await.unwrap();
    let answer = call.await.unwrap();
    assert_eq!(answer, Err(ClusterError::Timeout.into()));
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Answer `requests` requests with `answer`.
async fn answer_all(listener: TcpListener, answer: String, requests: usize) {
    for _ in 0..requests {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        // A refused body is not read to its end.
        let _ = stream.write_all(answer.as_bytes()).await;
    }
}

/// A read that brings nothing is dropped, and its charge with it: the call
/// asks again for less, or is about to be answered in a line.
#[tokio::test]
async fn a_read_that_fails_is_no_longer_charged() {
    let budget = AnswerBudget::new(4 * 1024 * 1024);
    let too_large = format!("[{}0]", "0,".repeat(100_000));
    let malformed = "[".repeat(100_000);
    for (body, max) in [(too_large, 150_000), (malformed, 200_000)] {
        let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
        let (listener, backend) = local(Duration::from_secs(5)).await;
        let served = tokio::spawn(answer_all(listener, head + &body, 1));
        let account = budget.call(&budget.share());
        account.hold(1_000).unwrap();
        let read = account.clone().scope(backend.get("q", &[], max)).await;
        assert!(read.is_err());
        assert_eq!(account.held(), 1_000, "still charged");
        served.await.unwrap();
    }
}

/// A buffer grows by as much as it has, and what is not filled is there too.
#[tokio::test]
async fn a_body_is_charged_by_the_room_it_takes() {
    let budget = AnswerBudget::new(16 * 1024 * 1024);
    let account = budget.call(&budget.share());
    let body = "x".repeat(3_000_000);
    let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
    let (listener, _) = local(Duration::from_secs(5)).await;
    let url = format!("http://{}", listener.local_addr().unwrap());
    let served = tokio::spawn(answer_all(listener, head + &body, 1));
    let response = reqwest::get(&url).await.unwrap();
    let (text, _) = read_capped(response, 8 * 1024 * 1024, Some(&account))
        .await
        .unwrap();
    assert!(text.capacity() > text.len(), "{}", text.capacity());
    assert_eq!(account.held(), text.capacity());
    served.await.unwrap();
}

/// What a cluster sends is charged to the call while it is read. The reply to
/// a change is not: the change has been made.
#[tokio::test]
async fn a_body_is_charged_to_the_call_unless_it_answers_a_change() {
    let budget = AnswerBudget::new(0);
    let memory = || budget.call(&budget.share());
    // Under what every call may hold as text, over it as a tree.
    let body = format!("[{}0]", "0,".repeat(10_000));
    let answer = format!(
        "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );

    let (listener, backend) = local(Duration::from_secs(5)).await;
    let url = format!("http://{}", listener.local_addr().unwrap());
    let served = tokio::spawn(answer_all(listener, answer, 3));
    let read = memory().scope(backend.get("q", &[], 1024 * 1024)).await;
    assert_eq!(read, Err(ClusterError::NoMemory(Full::Caller).into()));

    let account = memory();
    let text = read_capped(reqwest::get(&url).await.unwrap(), 9_999, Some(&account));
    assert_eq!(
        text.await.map(|(text, cut)| (text.len(), cut)),
        Ok((9_999, true))
    );
    let reply = read_json(reqwest::get(&url).await.unwrap(), 1024 * 1024, None);
    assert!(memory().scope(reply).await.is_ok());
    served.await.unwrap();
}
