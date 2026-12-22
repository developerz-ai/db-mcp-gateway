//! What `/token` answers when its COMMIT gets no reply. The state DB may have
//! committed or not, and the client must end signed in either way: the new
//! pair reaches it, or what it presented still works when it retries.
//!
//! A proxy between the gateway and the state DB singles out that one COMMIT.
//! Every other statement, and every other connection, goes through.
//!
//! `#[serial_test::parallel(world)]`: every test touches only rows of its own
//! uniquely-named subject.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use db_mcp_gateway::auth::oauth::{AuthCodes, RefreshTokens};
use reqwest::StatusCode;
use serde_json::Value;
use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::AbortHandle;
use uuid::Uuid;

use crate::auth_state_db_stall::pool_through;
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, no_redirect_client};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, chains_of, cleanup_sub, identity, live_grants, mint_chain,
};
use crate::pg_unnamed_statements_real_db::Frames;

// RFC 7636 Appendix B test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "http://127.0.0.1:54601/callback";

/// How long a test's client waits for an answer. The gateway takes 4 s for one
/// by design when a step of it meets a state DB that is silent.
pub(crate) const CLIENT_PATIENCE: Duration = Duration::from_secs(30);

/// What happens to the next COMMIT.
#[derive(Clone, Copy)]
pub(crate) enum Fault {
    /// It lands; its reply never comes, and the connection stays open.
    ReplyHeld,
    /// It lands, and the connection breaks before the reply gets through.
    ReplyLost,
    /// It never arrives: the connection breaks first.
    Lost,
}

pub(crate) struct CommitProxy {
    pub(crate) addr: SocketAddr,
    armed: Arc<Mutex<Option<Fault>>>,
    refusing: Arc<AtomicBool>,
    conns: Arc<Mutex<Vec<AbortHandle>>>,
}

impl CommitProxy {
    pub(crate) async fn start() -> Self {
        let state_db: PgConnectOptions = state_db_url().parse().expect("state DB URL");
        let upstream = (state_db.get_host().to_owned(), state_db.get_port());
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let armed: Arc<Mutex<Option<Fault>>> = Arc::default();
        let next = armed.clone();
        let refusing: Arc<AtomicBool> = Arc::default();
        let refuses = refusing.clone();
        let conns: Arc<Mutex<Vec<AbortHandle>>> = Arc::default();
        let opened = conns.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(server) = TcpStream::connect(upstream.clone()).await else {
                    continue;
                };
                // Under the lock that a refusal cuts under, so none slips past.
                let mut opened = opened.lock().unwrap();
                if !refuses.load(Ordering::SeqCst) {
                    let conn = tokio::spawn(forward(client, server, next.clone()));
                    opened.push(conn.abort_handle());
                }
            }
        });
        Self {
            addr,
            armed,
            refusing,
            conns,
        }
    }

    pub(crate) fn arm(&self, fault: Fault) {
        *self.armed.lock().unwrap() = Some(fault);
    }

    pub(crate) fn assert_fired(&self) {
        let fired = self.armed.lock().unwrap().is_none();
        assert!(fired, "no COMMIT was sent");
    }

    /// Break every connection, as a restart does; new ones work.
    pub(crate) fn cut(&self) -> usize {
        let conns = self.conns.lock().unwrap();
        conns.iter().for_each(AbortHandle::abort);
        conns.len()
    }

    /// [`Self::cut`], and see the next connection opened.
    pub(crate) async fn cut_until_reconnected(&self) {
        let broken = self.cut();
        self.wait_for_more_than(broken).await;
    }

    /// Break every connection, and each new one until [`Self::serve_again`].
    pub(crate) fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
        self.cut();
    }

    /// End [`Self::refuse`], and see the next connection opened.
    pub(crate) async fn serve_again(&self) {
        let broken = self.conns.lock().unwrap().len();
        self.refusing.store(false, Ordering::SeqCst);
        self.wait_for_more_than(broken).await;
    }

    async fn wait_for_more_than(&self, broken: usize) {
        wait_for("a new connection", || {
            self.conns.lock().unwrap().len() > broken
        })
        .await;
    }
}

async fn wait_for(what: &str, seen: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !seen() {
        assert!(Instant::now() < deadline, "never saw {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn forward(mut client: TcpStream, mut server: TcpStream, armed: Arc<Mutex<Option<Fault>>>) {
    let (mut from_client, mut from_server) = ([0u8; 8192], [0u8; 8192]);
    let mut frames = Frames::from_client();
    loop {
        tokio::select! {
            read = client.read(&mut from_client) => {
                let Ok(n @ 1..) = read else { return };
                for sent in frames.feed(&from_client[..n]) {
                    let commits = sent.raw.ends_with(b"COMMIT\0");
                    let fault = if commits { armed.lock().unwrap().take() } else { None };
                    let lost = matches!(fault, Some(Fault::Lost));
                    if lost || server.write_all(&sent.raw).await.is_err() {
                        return;
                    }
                    if matches!(fault, Some(Fault::ReplyLost)) {
                        // The server has answered, so the COMMIT has landed.
                        let _ = server.read(&mut from_server).await;
                        return;
                    }
                    if matches!(fault, Some(Fault::ReplyHeld)) {
                        // Both sockets stay open and silent until the test ends.
                        std::future::pending::<()>().await;
                    }
                }
            }
            read = server.read(&mut from_server) => {
                let Ok(n @ 1..) = read else { return };
                if client.write_all(&from_server[..n]).await.is_err() {
                    return;
                }
            }
        }
    }
}

/// A gateway whose whole state DB, at `url`, is behind `proxy`.
pub(crate) async fn gateway_behind(proxy: &CommitProxy, url: &str) -> String {
    let pool = pool_through(url, proxy.addr, 5).await;
    GatewayBuilder::new(EMPTY_YAML)
        .codes(AuthCodes::with_db(pool.clone()))
        .refresh(RefreshTokens::with_db(pool.clone(), CHAIN_TTL))
        .spawn(pool)
        .await
        .url
}

pub(crate) async fn post_token(gateway: &str, form: &[(&str, &str)]) -> (StatusCode, Value) {
    let resp = no_redirect_client()
        .post(format!("{gateway}/token"))
        .timeout(CLIENT_PATIENCE)
        .form(form)
        .send()
        .await
        .expect("POST /token");
    (resp.status(), resp.json().await.expect("JSON body"))
}

/// The client's side: a `503 temporarily_unavailable` asks for the same
/// request again, and it obliges for as long as an outage may last. Its new
/// refresh token.
pub(crate) async fn new_pair(gateway: &str, form: &[(&str, &str)]) -> String {
    let (mut status, mut body) = post_token(gateway, form).await;
    let patience = Instant::now() + Duration::from_secs(10);
    while status == StatusCode::SERVICE_UNAVAILABLE && Instant::now() < patience {
        assert_eq!(body["error"], "temporarily_unavailable", "{body}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        (status, body) = post_token(gateway, form).await;
    }
    assert_eq!(status, StatusCode::OK, "the client is signed out: {body}");
    body["refresh_token"].as_str().expect("token").to_owned()
}

pub(crate) fn refresh_form(token: &str) -> [(&str, &str); 2] {
    [("grant_type", "refresh_token"), ("refresh_token", token)]
}

pub(crate) fn code_form(code: &str) -> [(&str, &str); 4] {
    [
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", REDIRECT),
        ("code_verifier", PKCE_VERIFIER),
    ]
}

pub(crate) async fn seed_code(pool: &PgPool, sub: &str) -> String {
    let code = Uuid::new_v4().simple().to_string();
    let (challenge, redirect) = (PKCE_CHALLENGE.to_owned(), REDIRECT.to_owned());
    AuthCodes::with_db(pool.clone())
        .insert(&code, identity(sub), challenge, redirect, "c1".into())
        .await
        .expect("code stored");
    code
}

/// The pair in hand is the live one, and the token before it stays spent.
async fn assert_signed_in(gateway: &str, direct: &PgPool, sub: &str, pair: &str, spent: &str) {
    assert_eq!(live_grants(direct, sub).await, (1, 1), "one pair, not two");
    let (status, body) = post_token(gateway, &refresh_form(spent)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a spent token: {body}");
    assert_eq!(body["error"], "invalid_grant", "{body}");
    new_pair(gateway, &refresh_form(pair)).await;
    let chains = chains_of(direct, sub).await;
    cleanup_sub(direct, sub, &chains).await;
}

pub(crate) fn subject(tag: &str) -> String {
    format!("{tag}-{}", Uuid::new_v4().simple())
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refresh_whose_commit_reply_is_held_back_keeps_the_user_signed_in() {
    let direct = state_pool().await;
    let sub = subject("commit-held-refresh");
    let first = mint_chain(&direct, &sub).await.refresh_token;
    let proxy = CommitProxy::start().await;
    let gateway = gateway_behind(&proxy, &state_db_url()).await;

    proxy.arm(Fault::ReplyHeld);
    let pair = new_pair(&gateway, &refresh_form(&first)).await;
    proxy.assert_fired();
    assert_signed_in(&gateway, &direct, &sub, &pair, &first).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_login_whose_commit_reply_is_held_back_is_signed_in() {
    let direct = state_pool().await;
    let sub = subject("commit-held-login");
    let code = seed_code(&direct, &sub).await;
    let proxy = CommitProxy::start().await;
    let gateway = gateway_behind(&proxy, &state_db_url()).await;

    proxy.arm(Fault::ReplyHeld);
    let first = new_pair(&gateway, &code_form(&code)).await;
    proxy.assert_fired();

    let (status, body) = post_token(&gateway, &code_form(&code)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "a spent code: {body}");
    let pair = new_pair(&gateway, &refresh_form(&first)).await;
    assert_signed_in(&gateway, &direct, &sub, &pair, &first).await;
}

/// Nothing was committed, so what the client presented is as good as before.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_commit_that_never_arrived_leaves_the_code_and_the_token_redeemable() {
    let direct = state_pool().await;
    let sub = subject("commit-lost");
    let code = seed_code(&direct, &sub).await;
    let proxy = CommitProxy::start().await;
    let gateway = gateway_behind(&proxy, &state_db_url()).await;

    proxy.arm(Fault::Lost);
    let first = new_pair(&gateway, &code_form(&code)).await;
    proxy.assert_fired();
    proxy.arm(Fault::Lost);
    let pair = new_pair(&gateway, &refresh_form(&first)).await;
    proxy.assert_fired();
    assert_signed_in(&gateway, &direct, &sub, &pair, &first).await;
}
