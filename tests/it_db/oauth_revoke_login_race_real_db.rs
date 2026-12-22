//! Logout and the admin `revoke-sessions` against a login that is being
//! completed at that moment, over HTTP on the state-DB stores: a code at
//! `/token`, a consent at `/authorize/consent`. Whatever the order, the
//! subject ends with no session, no refresh token, no code and no consent.
//!
//! `#[serial_test::parallel(world)]`: every test touches only rows of its own
//! uniquely-named subjects.

use std::time::{Duration, Instant};

use db_mcp_gateway::auth::SessionStore;
use db_mcp_gateway::auth::oauth::{AuthCodes, OAuthBridge, PendingFlows, RefreshTokens};
use db_mcp_gateway::state::oauth::{delete_refresh_tokens_for_sub, lock_subject};
use reqwest::{Response, StatusCode};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use uuid::Uuid;

use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, TestGateway, no_redirect_client};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, chains_of, cleanup_sub, identity, live_grants, session_store,
};

// RFC 7636 Appendix B test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "https://app.example/cb";
const CSRF: &str = "csrf";
const ROUNDS: usize = 200;

/// A gateway on its own pool, whose connections carry `name` so that a test
/// can see them wait for a lock.
struct Login {
    gateway: TestGateway,
    http: reqwest::Client,
    pool: PgPool,
    name: String,
    sub: String,
    code: String,
    consent_id: String,
}

impl Login {
    async fn start() -> Self {
        // Migrates the state DB first.
        state_pool().await;
        let name = format!("login-race-{}", Uuid::new_v4().simple());
        let options: PgConnectOptions = state_db_url().parse().expect("state DB URL");
        let pool = PgPoolOptions::new()
            .max_connections(6)
            .connect_with(options.application_name(&name))
            .await
            .expect("state DB");
        let gateway = GatewayBuilder::new(EMPTY_YAML)
            .db_login_stores(&pool)
            .spawn(pool.clone())
            .await;
        let mut login = Self {
            gateway,
            http: no_redirect_client(),
            pool,
            name,
            sub: String::new(),
            code: String::new(),
            consent_id: String::new(),
        };
        login.next_subject().await;
        login
    }

    /// A new subject with one code and one consent waiting.
    async fn next_subject(&mut self) {
        self.sub = format!("login-race-{}", Uuid::new_v4().simple());
        self.code = Uuid::new_v4().simple().to_string();
        self.consent_id = Uuid::new_v4().simple().to_string();
        AuthCodes::with_db(self.pool.clone())
            .insert(
                &self.code,
                identity(&self.sub),
                PKCE_CHALLENGE.into(),
                REDIRECT.into(),
                "mcp-race".into(),
            )
            .await
            .expect("code stored");
        let bridge = OAuthBridge {
            client_id: "mcp-race".into(),
            client_name: None,
            client_redirect_uri: REDIRECT.into(),
            client_state: "client-state".into(),
            code_challenge: PKCE_CHALLENGE.into(),
            resource: None,
        };
        let key = &self.gateway.auth_config.session_signing_key;
        PendingFlows::with_db(self.pool.clone(), key)
            .insert_consent(&self.consent_id, CSRF, identity(&self.sub), bridge)
            .await
            .expect("consent stored");
    }

    fn redeem(&self) -> impl Future<Output = Response> + Send + 'static {
        self.post(
            "/token",
            vec![
                ("grant_type", "authorization_code".to_owned()),
                ("code", self.code.clone()),
                ("redirect_uri", REDIRECT.to_owned()),
                ("code_verifier", PKCE_VERIFIER.to_owned()),
            ],
        )
    }

    fn approve(&self) -> impl Future<Output = Response> + Send + 'static {
        self.post(
            "/authorize/consent",
            vec![
                ("consent_id", self.consent_id.clone()),
                ("csrf", CSRF.to_owned()),
                ("decision", "approve".to_owned()),
            ],
        )
    }

    fn post(
        &self,
        path: &str,
        form: Vec<(&'static str, String)>,
    ) -> impl Future<Output = Response> + Send + 'static {
        let request = self
            .http
            .post(format!("{}{path}", self.gateway.url))
            .form(&form);
        async move { request.send().await.expect("the gateway answers") }
    }

    fn revoke(&self) -> impl Future<Output = ()> + Send + 'static {
        let (pool, sub) = (self.pool.clone(), self.sub.clone());
        async move {
            RefreshTokens::with_db(pool.clone(), CHAIN_TTL)
                .end_all_for_sub(&session_store(&pool), &sub)
                .await
                .expect("revoke");
        }
    }

    /// Until `count` connections of this login queue for an advisory lock.
    async fn wait_for_queue(&self, observer: &PgPool, count: i64) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity \
                 WHERE application_name = $1 AND wait_event_type = 'Lock'",
            )
            .bind(&self.name)
            .fetch_one(observer)
            .await
            .expect("activity");
            if waiting >= count {
                return;
            }
            assert!(Instant::now() < deadline, "{waiting} of {count} waiting");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// `(sessions, refresh tokens, codes, consents)` the subject still has.
    async fn left(&self) -> (i64, i64, i64, i64) {
        let (sessions, tokens) = live_grants(&self.pool, &self.sub).await;
        let (codes, consents) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM oauth_auth_codes WHERE user_sub = $1), \
                    (SELECT count(*) FROM oauth_pending_consents WHERE user_sub = $1)",
        )
        .bind(&self.sub)
        .fetch_one(&self.pool)
        .await
        .expect("count");
        (sessions, tokens, codes, consents)
    }

    async fn cleanup(&self) {
        let chains = chains_of(&self.pool, &self.sub).await;
        cleanup_sub(&self.pool, &self.sub, &chains).await;
        for table in ["oauth_auth_codes", "oauth_pending_consents"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE user_sub = $1"
            )))
            .bind(&self.sub)
            .execute(&self.pool)
            .await
            .expect("cleanup");
        }
    }
}

/// Both queue for the subject lock, the revoke first, the redemption with its
/// code already looked up.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_redemption_behind_a_revoke_gets_nothing() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let mut lock = direct.begin().await.expect("begin");
    lock_subject(&mut *lock, &login.sub).await.expect("lock");

    let revoke = tokio::spawn(login.revoke());
    login.wait_for_queue(&direct, 1).await;
    let redeem = tokio::spawn(login.redeem());
    login.wait_for_queue(&direct, 2).await;
    lock.rollback().await.expect("release");
    revoke.await.expect("join");
    let answer = redeem.await.expect("join");

    let (status, left) = (answer.status(), login.left().await);
    login.cleanup().await;
    assert_eq!(left, (0, 0, 0, 0));
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// The redemption gives up waiting while the revoke is still under way, and
/// asks its client to retry. The retry finds no code.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_redemption_that_fails_during_a_revoke_leaves_no_code() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let mut revoke = direct.begin().await.expect("begin");
    lock_subject(&mut *revoke, &login.sub).await.expect("lock");

    let redeem = tokio::spawn(login.redeem());
    login.wait_for_queue(&direct, 1).await;
    SessionStore::revoke_all_for_sub_in(&mut revoke, &login.sub)
        .await
        .expect("revoke sessions");
    delete_refresh_tokens_for_sub(&mut *revoke, &login.sub)
        .await
        .expect("delete refresh tokens");
    let failed = redeem.await.expect("join").status();
    revoke.commit().await.expect("commit the revoke");

    let retried = login.redeem().await.status();
    let left = login.left().await;
    login.cleanup().await;
    assert_eq!(failed, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(left, (0, 0, 0, 0));
    assert_eq!(retried, StatusCode::BAD_REQUEST);
}

/// The approval has read its consent and waits to store the code when the
/// revoke runs from start to end.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_approval_overtaken_by_a_revoke_releases_no_code() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let mut lock = direct.begin().await.expect("begin");
    // What every new code queues for.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('oauth_auth_codes', 0))")
        .execute(&mut *lock)
        .await
        .expect("lock");

    let approve = tokio::spawn(login.approve());
    login.wait_for_queue(&direct, 1).await;
    login.revoke().await;
    lock.rollback().await.expect("release");
    let answer = approve.await.expect("join");

    let (location, left) = (answer.headers().get("location"), login.left().await);
    login.cleanup().await;
    assert_eq!(left, (0, 0, 0, 0));
    assert!(location.is_none(), "sent to {location:?}");
}

/// No order forced: the revoke starts a little later each round, up to twice
/// what the other two take here, so that it falls before, into and after them.
#[tokio::test]
#[serial_test::parallel(world)]
async fn no_login_outlives_a_revoke_it_raced() {
    let mut login = Login::start().await;
    let mut survivors = Vec::new();
    let (mut signed_in, mut approved) = (0, 0);
    let mut undisturbed = Duration::ZERO;
    // The first is slower than the rest: it opens the connections.
    for _ in 0..3 {
        login.cleanup().await;
        login.next_subject().await;
        let started = Instant::now();
        tokio::join!(login.redeem(), login.approve());
        undisturbed = started.elapsed();
    }
    login.cleanup().await;
    for round in 0..ROUNDS {
        login.next_subject().await;
        let delay = undisturbed * (round as u32 % 40) / 20;
        let (redeemed, answer, ()) = tokio::join!(login.redeem(), login.approve(), async {
            tokio::time::sleep(delay).await;
            login.revoke().await;
        });
        signed_in += usize::from(redeemed.status() == StatusCode::OK);
        approved += usize::from(answer.headers().contains_key("location"));
        let left = login.left().await;
        if left != (0, 0, 0, 0) {
            survivors.push((round, left));
        }
        login.cleanup().await;
    }
    assert_eq!(survivors, Vec::new(), "of {ROUNDS} rounds");
    for came_first in [signed_in, approved] {
        assert!(
            (1..ROUNDS).contains(&came_first),
            "no race: signed in {signed_in} times, approved {approved} times of {ROUNDS}"
        );
    }
}
