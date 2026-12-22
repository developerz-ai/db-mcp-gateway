//! A login or refresh in the middle of a state-DB failover: a new connection
//! reaches a standby, which answers reads and advisory locks as the primary
//! does. What it knows may be older, or newer, than what survives the failover,
//! so nothing it says may be told to a client.
//!
//! Each test has a scratch database. Its "standby" is a schema with a copy of
//! the login tables from another moment; per-database settings lead the
//! connections opened from then on to that copy, read-only. The test's own
//! connection stays with the primary.
//!
//! `#[serial_test::parallel(world)]`: nothing here is shared.

use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use db_mcp_gateway::auth::oauth::{OAuthBridge, PendingFlows};
use db_mcp_gateway::state;
use reqwest::StatusCode;
use sqlx::{Executor, PgPool};

use crate::audit_state_support::{ScratchDatabase, close_all};
use crate::auth_commit_outcome_real_db::{
    CLIENT_PATIENCE, CommitProxy, Fault, code_form, gateway_behind, new_pair, post_token,
    refresh_form, seed_code, subject,
};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, no_redirect_client};
use crate::oauth_revoke_race_real_db::{identity, live_grants, mint_chain};

/// A referenced table before the one that refers to it.
const TABLES: [&str; 5] = [
    "sessions",
    "oauth_refresh_tokens",
    "oauth_refresh_rotated",
    "oauth_auth_codes",
    "oauth_pending_consents",
];
/// How long the standby is all there is.
const FAILOVER: Duration = Duration::from_secs(2);

struct StateDb {
    scratch: ScratchDatabase,
    /// On the primary: opened before any failover, and used one at a time.
    primary: PgPool,
}

impl StateDb {
    async fn create() -> Self {
        let scratch = ScratchDatabase::create().await;
        let primary = state::connect(&scratch.url, NonZeroU32::MIN)
            .await
            .expect("migrate the scratch database");
        Self { scratch, primary }
    }

    async fn run(&self, sql: String) {
        self.primary
            .execute(sqlx::AssertSqlSafe(sql))
            .await
            .expect("arrange the scratch database");
    }

    /// Keep the login tables, as they are now, in `schema`.
    async fn copy_to(&self, schema: &str) {
        // With its indexes: an `ON CONFLICT` does not plan without them.
        let tables = TABLES.map(|t| {
            format!(
                "CREATE TABLE {schema}.{t} (LIKE public.{t} INCLUDING ALL); \
                 INSERT INTO {schema}.{t} TABLE public.{t};"
            )
        });
        self.run(format!("CREATE SCHEMA {schema}; {}", tables.concat()))
            .await;
    }

    /// Put the primary back to what `schema` kept.
    async fn go_back_to(&self, schema: &str) {
        let all = TABLES.map(|t| format!("public.{t}")).join(", ");
        let rows = TABLES.map(|t| format!("INSERT INTO public.{t} TABLE {schema}.{t};"));
        self.run(format!("TRUNCATE {all}; {}", rows.concat())).await;
    }

    async fn alter(&self, changes: &[String]) {
        let name = self.scratch.url.rsplit('/').next().expect("database name");
        let alter = |change: &String| format!("ALTER DATABASE \"{name}\" {change};");
        self.run(changes.iter().map(alter).collect()).await;
    }

    /// From now on a new connection gets the standby that `schema` stands for.
    async fn fail_over_to(&self, schema: &str) {
        self.alter(&[
            "SET default_transaction_read_only = on".to_owned(),
            format!("SET search_path = {schema}"),
        ])
        .await;
    }

    /// New connections reach the primary again.
    async fn promote(&self) {
        self.alter(&["RESET ALL".to_owned()]).await;
    }

    async fn wait_for_a_rotation(&self) {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let landed: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT FROM oauth_refresh_rotated)")
                    .fetch_one(&self.primary)
                    .await
                    .expect("look for the tombstone");
            if landed {
                return;
            }
            assert!(Instant::now() < deadline, "the COMMIT did not land");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// `pair` is the subject's only grant, and works.
    async fn assert_signed_in(self, gateway: &str, sub: &str, pair: &str) {
        assert_eq!(live_grants(&self.primary, sub).await, (1, 1));
        new_pair(gateway, &refresh_form(pair)).await;
        self.scratch.drop_database().await;
    }
}

/// The standby has yet to replay the commit: to it, the old token is live and
/// the new one unknown.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_standby_behind_the_commit_does_not_sign_the_user_out() {
    let db = StateDb::create().await;
    let sub = subject("failover-behind");
    let first = mint_chain(&db.primary, &sub).await.refresh_token;
    db.copy_to("standby").await;
    let proxy = CommitProxy::start().await;
    let gateway = gateway_behind(&proxy, &db.scratch.url).await;

    proxy.arm(Fault::ReplyHeld);
    let refresh = {
        let gateway = gateway.clone();
        tokio::spawn(async move { new_pair(&gateway, &refresh_form(&first)).await })
    };
    // From here on a retry cannot help: what the client presented is spent.
    db.wait_for_a_rotation().await;
    db.fail_over_to("standby").await;
    proxy.cut_until_reconnected().await;
    tokio::time::sleep(FAILOVER).await;
    db.promote().await;

    let pair = refresh.await.expect("the client gets a pair");
    db.assert_signed_in(&gateway, &sub, &pair).await;
}

/// The old primary took the commit, was demoted before any standby had it, and
/// still answers: to it the new pair is live, to the new primary unknown.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_demoted_primary_does_not_hand_out_a_pair_that_was_lost() {
    let db = StateDb::create().await;
    let sub = subject("failover-ahead");
    let first = mint_chain(&db.primary, &sub).await.refresh_token;
    db.copy_to("before").await;
    let proxy = CommitProxy::start().await;
    let gateway = gateway_behind(&proxy, &db.scratch.url).await;

    proxy.arm(Fault::ReplyHeld);
    let refresh = {
        let gateway = gateway.clone();
        tokio::spawn(async move { new_pair(&gateway, &refresh_form(&first)).await })
    };
    db.wait_for_a_rotation().await;
    // Until it is demoted, it would hand out the pair with good reason.
    proxy.refuse();
    db.copy_to("demoted").await;
    db.fail_over_to("demoted").await;
    db.go_back_to("before").await;
    proxy.serve_again().await;
    tokio::time::sleep(FAILOVER).await;
    db.promote().await;

    let pair = refresh.await.expect("the client gets a pair");
    db.assert_signed_in(&gateway, &sub, &pair).await;
}

/// A code, a consent and a refresh token the standby has not heard of are not
/// thereby spent or unknown: the client is asked to retry, and that works.
#[tokio::test]
#[serial_test::parallel(world)]
async fn what_a_standby_does_not_know_is_not_refused() {
    let db = StateDb::create().await;
    db.copy_to("standby").await;
    let pool = state::connect_background(&db.scratch.url)
        .await
        .expect("a pool on the primary");
    let gateway = GatewayBuilder::new(EMPTY_YAML)
        .db_login_stores(&pool)
        .spawn(pool.clone())
        .await;
    db.fail_over_to("standby").await;
    close_all(&pool).await;

    let code = seed_code(&db.primary, &subject("standby-code")).await;
    let revoked = subject("standby-revoke");
    let token = mint_chain(&db.primary, &revoked).await.refresh_token;
    let bridge = OAuthBridge {
        client_id: "mcp-standby".into(),
        client_name: None,
        client_redirect_uri: "https://app.example/cb".into(),
        client_state: "client-state".into(),
        code_challenge: "challenge".into(),
        resource: None,
    };
    let approver = identity(&subject("standby-consent"));
    PendingFlows::with_db(db.primary.clone(), &gateway.auth_config.session_signing_key)
        .insert_consent("consent", "csrf", approver, bridge)
        .await
        .expect("consent stored");
    let post = async |path: &str, form: &[(&str, &str)]| {
        let request = no_redirect_client().post(format!("{}{path}", gateway.url));
        let request = request.timeout(CLIENT_PATIENCE).form(form);
        let answer = request.send().await.expect("answer");
        answer.status()
    };
    let approval = [
        ("consent_id", "consent"),
        ("csrf", "csrf"),
        ("decision", "approve"),
    ];

    let (status, body) = post_token(&gateway.url, &code_form(&code)).await;
    let on_standby = [
        status,
        post("/authorize/consent", &approval).await,
        post("/revoke", &[("token", &token)]).await,
    ];
    db.promote().await;
    assert_eq!(on_standby, [StatusCode::SERVICE_UNAVAILABLE; 3], "{body}");

    new_pair(&gateway.url, &code_form(&code)).await;
    assert_eq!(
        post("/authorize/consent", &approval).await,
        StatusCode::SEE_OTHER
    );
    assert_eq!(post("/revoke", &[("token", &token)]).await, StatusCode::OK);
    assert_eq!(live_grants(&db.primary, &revoked).await, (0, 0));
    db.scratch.drop_database().await;
}
