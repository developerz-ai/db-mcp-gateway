//! Logout and the admin `revoke-sessions` also end the logins a subject has
//! under way: an unanswered consent and an unredeemed code already hold a
//! verified identity, so either would turn into a new session and refresh
//! chain after the revoke, with no further word from the IdP.
//!
//! `#[serial_test::parallel(world)]`: every test touches only rows of its own
//! uniquely-named subjects.

use db_mcp_gateway::auth::oauth::{AuthCodes, OAuthBridge, PendingFlows, RefreshTokens};
use sqlx::{Executor, PgPool};
use uuid::Uuid;

use crate::common::env::state_pool;
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, InFlightRotation, chains_of, cleanup_sub, identity, live_grants, mint_chain,
    session_store, strict_pool,
};

const CLIENT: &str = "mcp-kill-switch";
const REDIRECT: &str = "https://app.example/cb";
const QUICKSTART: &str = include_str!("../../website/docs/deployment/quickstart.md");

/// A subject one step short of a session, twice over.
pub(crate) struct LoginsUnderWay {
    pub(crate) sub: String,
    code: String,
    consent_id: String,
}

fn flows(pool: &PgPool) -> PendingFlows {
    let key = b"kill-switch-signing-key-0123456789".to_vec().into();
    PendingFlows::with_db(pool.clone(), &key)
}

pub(crate) async fn start_logins(pool: &PgPool) -> LoginsUnderWay {
    let logins = LoginsUnderWay {
        sub: format!("kill-switch-{}", Uuid::new_v4().simple()),
        code: Uuid::new_v4().simple().to_string(),
        consent_id: Uuid::new_v4().simple().to_string(),
    };
    AuthCodes::with_db(pool.clone())
        .insert(
            &logins.code,
            identity(&logins.sub),
            "challenge".into(),
            REDIRECT.into(),
            CLIENT.into(),
        )
        .await
        .expect("code stored");
    let bridge = OAuthBridge {
        client_id: CLIENT.into(),
        client_name: None,
        client_redirect_uri: REDIRECT.into(),
        client_state: "client-state".into(),
        code_challenge: "challenge".into(),
        resource: None,
    };
    flows(pool)
        .insert_consent(&logins.consent_id, "csrf", identity(&logins.sub), bridge)
        .await
        .expect("consent stored");
    logins
}

/// Take both, as the client and the user would: `(code, consent)` still live.
pub(crate) async fn finish_logins(pool: &PgPool, logins: &LoginsUnderWay) -> (bool, bool) {
    let code = AuthCodes::with_db(pool.clone())
        .take(&logins.code)
        .await
        .expect("state DB up");
    let consent = flows(pool)
        .take_consent(&logins.consent_id)
        .await
        .expect("state DB up");
    (code.is_some(), consent.is_some())
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn logout_ends_the_logins_the_subject_has_under_way() {
    let pool = state_pool().await;
    let (leaving, staying) = (start_logins(&pool).await, start_logins(&pool).await);

    RefreshTokens::with_db(pool.clone(), CHAIN_TTL)
        .end_all_for_sub(&session_store(&pool), &leaving.sub)
        .await
        .expect("logout");

    assert_eq!(finish_logins(&pool, &leaving).await, (false, false));
    assert_eq!(
        finish_logins(&pool, &staying).await,
        (true, true),
        "another subject's logins go on"
    );
}

/// The admin endpoint revokes inside its own audited transaction: a rollback
/// there must leave the logins as they were.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_admin_revoke_ends_them_only_once_it_commits() {
    let pool = state_pool().await;
    let (logins, sessions) = (start_logins(&pool).await, session_store(&pool));

    let mut rolled_back = pool.begin().await.expect("begin");
    let (_, ended) = sessions
        .revoke_all_for_sub_in(&mut rolled_back, &logins.sub)
        .await
        .expect("revoke");
    assert_eq!(ended, 2);
    rolled_back.rollback().await.expect("rollback");
    let held: i64 = sqlx::query_scalar(
        "SELECT (SELECT count(*) FROM oauth_auth_codes WHERE user_sub = $1) \
              + (SELECT count(*) FROM oauth_pending_consents WHERE user_sub = $1)",
    )
    .bind(&logins.sub)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(held, 2);

    // A code that has lapsed is no login any more, though the GC has yet to
    // come by.
    sqlx::query("UPDATE oauth_auth_codes SET expires_at = now() WHERE user_sub = $1")
        .bind(&logins.sub)
        .execute(&pool)
        .await
        .expect("lapse");
    let mut committed = pool.begin().await.expect("begin");
    let (_, ended) = sessions
        .revoke_all_for_sub_in(&mut committed, &logins.sub)
        .await
        .expect("revoke");
    assert_eq!(ended, 1);
    committed.commit().await.expect("commit");
    assert_eq!(finish_logins(&pool, &logins).await, (false, false));
}

/// What the quickstart has an operator run who has no admin API, as `psql`
/// sends it: a literal for each `:'sub'`.
fn documented_revoke(sub: &str) -> String {
    let (_, section) = QUICKSTART
        .split_once("### Revoke sessions without the admin API\n")
        .expect("section in quickstart.md");
    let (_, sql) = section.split_once("```sql\n").expect("sql fence");
    let (sql, _) = sql.split_once("```").expect("closing fence");
    let (_, sql) = sql
        .split_once("\\set sub '<user_sub>'\n")
        .expect("variable");
    sql.replace(":'sub'", &format!("'{sub}'"))
}

/// Run while a refresh has written its new pair and not committed.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_documented_statements_end_all_the_admin_api_would() {
    let pool = strict_pool().await;
    let logins = start_logins(&pool).await;
    let first = mint_chain(&pool, &logins.sub).await;
    let chains = chains_of(&pool, &logins.sub).await;

    let rotation = InFlightRotation::begin(&pool, &logins.sub, &first).await;
    let revoke = {
        let (pool, sql) = (pool.clone(), documented_revoke(&logins.sub));
        tokio::spawn(async move { pool.execute(sqlx::AssertSqlSafe(sql)).await })
    };
    rotation.commit_once_blocking(&pool).await;
    revoke.await.expect("join").expect("statements run");

    let left = live_grants(&pool, &logins.sub).await;
    let finished = finish_logins(&pool, &logins).await;
    cleanup_sub(&pool, &logins.sub, &chains).await;
    assert_eq!(left, (0, 0), "live sessions, refresh tokens");
    assert_eq!(finished, (false, false));
}
