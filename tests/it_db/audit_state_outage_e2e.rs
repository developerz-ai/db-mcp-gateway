//! What callers get while the network between a gateway and its state DB is
//! down for longer than one try lasts, over real HTTP and with the target
//! healthy: an answer in bounded time that says the gateway cannot serve now
//! and when to call again, never that the call or the gateway is broken. And
//! what is left when it is back: nothing held, and one row for each call.

use std::time::{Duration, Instant};

use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::state;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::audit_state_support::StallProxy;
use crate::common::audit::calls_for_request;
use crate::common::cleanup::delete_audit_calls;
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{GatewayBuilder, TestGateway};
use crate::common::pg_target::config_yaml;
use crate::permissions_listener_liveness_real_db::eventually;

const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - { name: app, role: app, password: app-dev-only }
permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_read }
"#;

/// Both audit writes at their 15 s, and room for a loaded machine.
const ANSWER_BY: Duration = Duration::from_secs(40);

/// One user of the gateway, with a session of their own.
struct User {
    sub: String,
    bearer: String,
}

struct Answer {
    status: u16,
    request_id: String,
    places_left: Option<String>,
    response: Value,
}

impl Answer {
    fn body(&self) -> Value {
        let text = self.response["result"]["content"][0]["text"].as_str();
        serde_json::from_str(text.unwrap_or_else(|| panic!("no body: {}", self.response)))
            .expect("JSON")
    }
}

async fn user(gateway: &TestGateway) -> User {
    let sub = format!("outage-{}", Uuid::new_v4().simple());
    let (groups, ttl) = (["engineers".to_owned()], Duration::from_secs(600));
    let session = gateway
        .sessions
        .create(&sub, "outage@example.com", &groups, ttl, None)
        .await
        .expect("create session");
    let key = &gateway.auth_config.session_signing_key;
    let bearer = jwt::issue(key, session.id, &sub, ttl).expect("issue JWT");
    User { sub, bearer }
}

async fn select(gateway: &TestGateway, user: &User, sql: &str) -> Answer {
    let http = reqwest::Client::new()
        .post(format!("{}/mcp", gateway.url))
        .bearer_auth(&user.bearer)
        .timeout(Duration::from_secs(80))
        .json(&json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "run_query",
                "arguments": { "server": "target", "database": "app", "sql": sql }
            }
        }))
        .send()
        .await
        .expect("answered");
    let header = |name: &str| Some(http.headers().get(name)?.to_str().ok()?.to_owned());
    Answer {
        status: http.status().as_u16(),
        request_id: header("x-request-id").expect("an id"),
        places_left: header("x-dbmcp-concurrency-remaining"),
        response: http.json().await.expect("JSON"),
    }
}

/// A gateway whose state DB is behind `proxy`.
async fn boot(proxy: &StallProxy) -> TestGateway {
    let size = 4.try_into().expect("not zero");
    let pool = state::connect(&proxy.url(&state_db_url()), size)
        .await
        .expect("connects through the proxy");
    GatewayBuilder::new(&config_yaml(YAML)).spawn(pool).await
}

/// Three callers meet the outage at three different steps: one whose session
/// the gateway has to look up, one whose grants it has to load, and one it
/// knows, whose call only needs its audit rows. A fourth hangs up during it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_outage_is_answered_in_time_as_one_and_leaves_nothing_behind() {
    let direct = state_pool().await;
    let proxy = StallProxy::start().await;
    let gateway = boot(&proxy).await;
    let (stranger, known, leaver) = (
        user(&gateway).await,
        user(&gateway).await,
        user(&gateway).await,
    );
    let mut before = None;
    for user in [&known, &leaver] {
        let answer = select(&gateway, user, "SELECT 1").await;
        assert!(answer.body()["rows"][0].is_array(), "{}", answer.response);
        before = answer.places_left;
    }

    proxy.stall();
    let began = Instant::now();
    let left = format!("SELECT '{}'::text AS m", Uuid::new_v4().simple());
    let leaving = async {
        let call = select(&gateway, &leaver, &left);
        let gave_up = tokio::time::timeout(Duration::from_secs(3), call).await;
        assert!(gave_up.is_err(), "answered without its audit row");
    };
    let (unknown, refused, ()) = tokio::join!(
        select(&gateway, &stranger, "SELECT 1"),
        select(&gateway, &known, "SELECT 1"),
        leaving,
    );
    let took = began.elapsed();
    assert!(took < ANSWER_BY, "{took:?}");

    assert_eq!(unknown.status, 503, "{}", unknown.response);
    let error = &unknown.response["error"];
    assert_eq!(error["code"], "state_db_unavailable", "{error}");
    let body = refused.body();
    assert_eq!(body["code"], "audit_unavailable", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    assert_eq!(body["retry_after_s"], 5, "{body}");
    assert!(body.get("write").is_none(), "a read has none: {body}");

    proxy.resume();
    for user in [&known, &leaver, &stranger] {
        eventually("every place the caller had is free again", || async {
            let answer = select(&gateway, user, "SELECT 1").await;
            let served = answer.response["result"]["isError"] == false;
            served && answer.places_left == before
        })
        .await;
    }
    let rows = calls_for_request(&direct, &refused.request_id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "audit_unavailable", "{rows:?}");
    let abandoned: Vec<(String, i64)> = sqlx::query_as(
        "SELECT outcome, count(*) FROM audit_calls WHERE user_sub = $1 AND sql = $2 GROUP BY 1",
    )
    .bind(&leaver.sub)
    .bind(&left)
    .fetch_all(&direct)
    .await
    .expect("audit_calls readable");
    assert_eq!(abandoned, [("cancelled".to_owned(), 1)]);
    for user in [&known, &leaver, &stranger] {
        delete_audit_calls(&direct, &user.sub).await;
    }
}

/// The state DB comes back after a caller's grants could not be read and
/// before its audit row is given up: the row is written, and the answer goes
/// out. It used to be `internal`, not retryable, with the advice to report a
/// gateway fault.
#[tokio::test]
#[serial_test::parallel(world)]
async fn grants_that_could_not_be_read_are_an_outage_not_a_fault() {
    let direct = state_pool().await;
    let proxy = StallProxy::start().await;
    let gateway = boot(&proxy).await;
    let user = user(&gateway).await;
    // The session is cached from here on, the grants are not.
    let session =
        jwt::verify(&gateway.auth_config.session_signing_key, &user.bearer).expect("its own JWT");
    gateway
        .sessions
        .lookup(session.sid.into())
        .await
        .expect("live");

    proxy.stall();
    let resume = async {
        // The load gives up after 2 s for a dead connection and 5 s for a new
        // one, the audit row 15 s after that.
        tokio::time::sleep(Duration::from_secs(12)).await;
        proxy.resume();
    };
    let (answer, ()) = tokio::join!(select(&gateway, &user, "SELECT 1"), resume);

    let body = answer.body();
    assert_eq!(body["code"], "unavailable", "{body}");
    assert_eq!(body["retryable"], true, "{body}");
    assert_eq!(body["retry_after_s"], 5, "{body}");
    let message = body["message"].as_str().expect("a message");
    assert!(
        message.contains("the gateway's own database did not answer"),
        "{message}"
    );
    let rows = calls_for_request(&direct, &answer.request_id).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(
        rows[0],
        ("unavailable".to_owned(), Some(message.to_owned()))
    );

    let again = select(&gateway, &user, "SELECT 1").await;
    assert!(again.body()["rows"][0].is_array(), "{}", again.response);
    delete_audit_calls(&direct, &user.sub).await;
}
