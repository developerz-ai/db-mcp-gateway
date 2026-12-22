//! Logout and the admin `revoke-sessions` against a login that is being
//! completed at that moment, over HTTP on the state-DB stores: a code at
//! `/token`, a consent at `/authorize/consent`. Whatever the order, the
//! subject ends with no session, no refresh token, no code and no consent.
//! And against one that is storing its first row, which the revoke ends unless
//! that login comes wholly after it.
//!
//! The test of a row being written is `#[serial_test::serial(world, state)]`
//! (it adds a trigger to each of the four tables); the rest touch only rows of
//! their own uniquely-named subjects.

use std::time::{Duration, Instant};

use db_mcp_gateway::auth::oauth::{AuthCodes, OAuthBridge, PendingFlows, RefreshTokens};
use db_mcp_gateway::state::oauth::{delete_refresh_tokens_for_sub, lock_subject};
use reqwest::{Response, StatusCode};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::auth_commit_outcome_real_db::CLIENT_PATIENCE;
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, TestGateway, no_redirect_client};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, SESSION_TTL, chains_of, cleanup_sub, identity, live_grants, session_store, token,
};

// RFC 7636 Appendix B test vector.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "https://app.example/cb";
const CSRF: &str = "csrf";
const ROUNDS: usize = 200;
/// Every table with rows of a subject that let it in, or soon will.
const TABLES: [&str; 4] = [
    "sessions",
    "oauth_auth_codes",
    "oauth_pending_consents",
    "oauth_refresh_tokens",
];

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
        self.unknown_subject();
        self.store_first("oauth_auth_codes").await;
        self.store_first("oauth_pending_consents").await;
    }

    /// A new subject with nothing.
    fn unknown_subject(&mut self) {
        self.sub = format!("login-race-{}", Uuid::new_v4().simple());
        self.code = Uuid::new_v4().simple().to_string();
        self.consent_id = Uuid::new_v4().simple().to_string();
    }

    /// Store the subject's row in `table` as the gateway does.
    fn store_first(&self, table: &'static str) -> impl Future<Output = ()> + Send + 'static {
        let (pool, identity) = (self.pool.clone(), identity(&self.sub));
        let (code, consent_id) = (self.code.clone(), self.consent_id.clone());
        let key = self.gateway.auth_config.session_signing_key.clone();
        async move {
            match table {
                "sessions" => session_store(&pool)
                    .create(
                        &identity.sub,
                        &identity.email,
                        &identity.groups,
                        SESSION_TTL,
                        None,
                    )
                    .await
                    .map(drop)
                    .expect("session stored"),
                "oauth_auth_codes" => AuthCodes::with_db(pool)
                    .insert(
                        &code,
                        identity,
                        PKCE_CHALLENGE.into(),
                        REDIRECT.into(),
                        "mcp-race".into(),
                    )
                    .await
                    .expect("code stored"),
                "oauth_pending_consents" => {
                    let bridge = OAuthBridge {
                        client_id: "mcp-race".into(),
                        client_name: None,
                        client_redirect_uri: REDIRECT.into(),
                        client_state: "client-state".into(),
                        code_challenge: PKCE_CHALLENGE.into(),
                        resource: None,
                    };
                    PendingFlows::with_db(pool, &key)
                        .insert_consent(&consent_id, CSRF, identity, bridge)
                        .await
                        .expect("consent stored");
                }
                "oauth_refresh_tokens" => RefreshTokens::with_db(pool, CHAIN_TTL)
                    .insert(&token(), identity)
                    .await
                    .expect("refresh token stored"),
                other => panic!("no first row in {other}"),
            }
        }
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
            .timeout(CLIENT_PATIENCE)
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

    /// [`Self::revoke`] on `pool`, all of it but the commit.
    async fn revoke_held_open(&self, pool: &PgPool) -> Transaction<'static, Postgres> {
        let mut revoke = pool.begin().await.expect("begin");
        lock_subject(&mut *revoke, &self.sub).await.expect("lock");
        session_store(pool)
            .revoke_all_for_sub_in(&mut revoke, &self.sub)
            .await
            .expect("revoke sessions");
        delete_refresh_tokens_for_sub(&mut *revoke, &self.sub)
            .await
            .expect("delete refresh tokens");
        revoke
    }

    /// Until `count` connections of this login queue for an advisory lock.
    async fn wait_for_queue(&self, observer: &PgPool, count: i64) {
        self.wait_for_queue_or(observer, count, || false).await;
    }

    /// [`Self::wait_for_queue`], unless what should have queued is `through`.
    async fn wait_for_queue_or(&self, observer: &PgPool, count: i64, through: impl Fn() -> bool) {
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
            if waiting >= count || through() {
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
    let revoke = login.revoke_held_open(&direct).await;
    let redeem = tokio::spawn(login.redeem());
    login.wait_for_queue(&direct, 1).await;
    let failed = redeem.await.expect("join").status();
    revoke.commit().await.expect("commit the revoke");

    let retried = login.redeem().await.status();
    let left = login.left().await;
    login.cleanup().await;
    assert_eq!(failed, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(left, (0, 0, 0, 0));
    assert_eq!(retried, StatusCode::BAD_REQUEST);
}

/// Holds every insert of one subject into one table open, its row written and
/// not yet committed, for as long as `shut` lives.
struct Gate {
    shut: Transaction<'static, Postgres>,
    table: &'static str,
    name: String,
}

impl Gate {
    async fn shut(pool: &PgPool, table: &'static str, sub: &str) -> Self {
        let name = format!("gate_{}", Uuid::new_v4().simple());
        let wait = format!("pg_advisory_xact_lock(hashtextextended('{name}', 0))");
        for ddl in [
            format!(
                "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN PERFORM {wait}; RETURN NULL; END $$"
            ),
            format!(
                "CREATE TRIGGER {name} AFTER INSERT ON {table} \
                 FOR EACH ROW WHEN (NEW.user_sub = '{sub}') EXECUTE FUNCTION {name}()"
            ),
        ] {
            run(pool, ddl).await;
        }
        let mut shut = pool.begin().await.expect("begin");
        sqlx::query(sqlx::AssertSqlSafe(format!("SELECT {wait}")))
            .execute(&mut *shut)
            .await
            .expect("lock");
        Self { shut, table, name }
    }

    async fn open(self, pool: &PgPool, inserts: impl Future<Output = ()>) {
        self.shut.rollback().await.expect("release");
        inserts.await;
        run(
            pool,
            format!("DROP TRIGGER {} ON {}", self.name, self.table),
        )
        .await;
        run(pool, format!("DROP FUNCTION {}()", self.name)).await;
    }
}

async fn run(pool: &PgPool, ddl: String) {
    sqlx::query(sqlx::AssertSqlSafe(ddl))
        .execute(pool)
        .await
        .expect("DDL");
}

/// A row that is written but not committed is invisible to the revoke, which
/// has to wait for it.
#[tokio::test]
#[serial_test::serial(world, state)]
async fn a_revoke_ends_the_login_whose_row_is_being_written() {
    let mut login = Login::start().await;
    let direct = state_pool().await;
    let mut survivors = Vec::new();
    for table in TABLES {
        login.cleanup().await;
        login.unknown_subject();
        let gate = Gate::shut(&direct, table, &login.sub).await;
        let insert = tokio::spawn(login.store_first(table));
        login.wait_for_queue(&direct, 1).await;
        let revoke = tokio::spawn(login.revoke());
        login
            .wait_for_queue_or(&direct, 2, || revoke.is_finished())
            .await;
        gate.open(&direct, async { insert.await.expect("join") })
            .await;
        revoke.await.expect("join");
        let left = login.left().await;
        if left != (0, 0, 0, 0) {
            survivors.push((table, left));
        }
    }
    login.cleanup().await;
    assert_eq!(survivors, Vec::new());
}

/// The other order. The login has stored nothing that the revoke could end, so
/// it is let in after it, as one is that the IdP answers a moment later.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_login_behind_a_revoke_is_a_new_one() {
    let mut login = Login::start().await;
    let direct = state_pool().await;
    for table in TABLES {
        login.cleanup().await;
        login.unknown_subject();
        let revoke = login.revoke_held_open(&direct).await;
        let insert = tokio::spawn(login.store_first(table));
        login.wait_for_queue(&direct, 1).await;
        revoke.commit().await.expect("commit the revoke");
        insert.await.expect("join");
        let (sessions, tokens, codes, consents) = login.left().await;
        assert_eq!(sessions + tokens + codes + consents, 1, "{table}");
    }
    login.cleanup().await;
}

/// The approval has read its consent and waits to store the code when the
/// revoke runs from start to end.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_approval_overtaken_by_a_revoke_releases_no_code() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let revoke = login.revoke_held_open(&direct).await;
    let approve = tokio::spawn(login.approve());
    login.wait_for_queue(&direct, 1).await;
    revoke.commit().await.expect("commit the revoke");
    let answer = approve.await.expect("join");

    let (location, left) = (answer.headers().get("location"), login.left().await);
    login.cleanup().await;
    assert_eq!(left, (0, 0, 0, 0));
    assert!(location.is_none(), "sent to {location:?}");
}

/// The consent cannot be spent in time: the user is sent back with an error,
/// and no code nobody knows of is left.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_approval_that_fails_stores_no_code() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let mut held = direct.begin().await.expect("begin");
    sqlx::query("SELECT 1 FROM oauth_pending_consents WHERE user_sub = $1 FOR UPDATE")
        .bind(&login.sub)
        .execute(&mut *held)
        .await
        .expect("hold the consent");
    let answer = login.approve().await;
    held.rollback().await.expect("release");

    let (location, left) = (answer.headers().get("location"), login.left().await);
    login.cleanup().await;
    let location = location.expect("sent back").to_str().expect("text");
    assert!(
        location.contains("error=temporarily_unavailable"),
        "{location}"
    );
    assert_eq!(left, (0, 0, 1, 1), "the code and consent it came with");
}

/// Both have read their row and wait for the subject lock when it lapses.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_code_or_consent_that_lapses_during_the_wait_is_refused() {
    let login = Login::start().await;
    let direct = state_pool().await;
    let mut lock = direct.begin().await.expect("begin");
    lock_subject(&mut *lock, &login.sub).await.expect("lock");
    let redeem = tokio::spawn(login.redeem());
    let approve = tokio::spawn(login.approve());
    login.wait_for_queue(&direct, 2).await;
    for table in ["oauth_auth_codes", "oauth_pending_consents"] {
        let lapse =
            format!("UPDATE {table} SET expires_at = clock_timestamp() WHERE user_sub = $1");
        sqlx::query(sqlx::AssertSqlSafe(lapse))
            .bind(&login.sub)
            .execute(&mut *lock)
            .await
            .expect("lapse");
    }
    lock.commit().await.expect("release");
    let (redeemed, approved) = (redeem.await.expect("join"), approve.await.expect("join"));

    let (sessions, tokens) = live_grants(&direct, &login.sub).await;
    login.cleanup().await;
    assert_eq!(redeemed.status(), StatusCode::BAD_REQUEST);
    assert_eq!((sessions, tokens), (0, 0));
    assert_eq!(approved.headers().get("location"), None);
}

/// No order forced: the revoke starts a little later each round, up to twice
/// what the other two take here, so that it falls before, into and after them.
/// The tests above force the orders; how often each comes up is not asserted.
#[tokio::test]
#[serial_test::parallel(world)]
async fn no_login_outlives_a_revoke_it_raced() {
    let mut login = Login::start().await;
    let mut survivors = Vec::new();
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
        tokio::join!(login.redeem(), login.approve(), async {
            tokio::time::sleep(delay).await;
            login.revoke().await;
        });
        let left = login.left().await;
        if left != (0, 0, 0, 0) {
            survivors.push((round, left));
        }
        login.cleanup().await;
    }
    assert_eq!(survivors, Vec::new(), "of {ROUNDS} rounds");
}
