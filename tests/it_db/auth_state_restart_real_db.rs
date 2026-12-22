//! The state DB restarts between two calls: every connection the pool holds is
//! broken, and it hands them out without asking, having used them moments ago.
//! The next login step or admin change must open a new one, not fail, whichever
//! of them comes first.
//!
//! `#[serial_test::parallel(world)]`: every test touches only rows of its own
//! uniquely-named subjects and clients.

use std::sync::Arc;
use std::time::{Duration, Instant};

use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::auth::oauth::{
    AuthCodes, ClientRegistry, OAuthBridge, PendingFlows, RefreshTokens,
};
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use futures::future::join_all;
use reqwest::StatusCode;
use serde_json::json;
use sqlx::PgPool;

use crate::auth_commit_outcome_real_db::{CommitProxy, subject};
use crate::auth_state_db_stall::pool_through;
use crate::common::cleanup::{
    delete_audit_calls, delete_permissions_audit, delete_permissions_user,
};
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, no_redirect_client};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, SESSION_TTL, chains_of, cleanup_sub, identity, live_grants, session_store, token,
};

const REDIRECT: &str = "https://app.example/cb";

struct RestartingDb {
    proxy: CommitProxy,
    pool: PgPool,
}

impl RestartingDb {
    async fn start() -> Self {
        let proxy = CommitProxy::start().await;
        let pool = pool_through(&state_db_url(), proxy.addr, 5).await;
        Self { proxy, pool }
    }

    /// Fill the pool with connections used just now, then break all of them.
    async fn restart(&self) {
        let held = join_all((0..5).map(|_| self.pool.acquire())).await;
        for conn in held {
            drop(conn.expect("connection"));
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.pool.num_idle() < 5 {
            assert!(Instant::now() < deadline, "the pool did not fill");
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        self.proxy.cut();
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn no_login_step_fails_on_a_connection_the_restart_broke() {
    let db = RestartingDb::start().await;
    let sub = subject("restart");
    let key = b"restart-signing-key-0123456789abc".to_vec().into();
    let flows = PendingFlows::with_db(db.pool.clone(), &key);
    let codes = AuthCodes::with_db(db.pool.clone());
    let clients = ClientRegistry::with_db(db.pool.clone());
    let refresh = RefreshTokens::with_db(db.pool.clone(), CHAIN_TTL);
    let sessions = session_store(&db.pool);
    let bridge = OAuthBridge {
        client_id: sub.clone(),
        client_name: None,
        client_redirect_uri: REDIRECT.into(),
        client_state: "client-state".into(),
        code_challenge: "challenge".into(),
        resource: None,
    };

    db.restart().await;
    clients
        .insert(sub.clone(), vec![REDIRECT.into()])
        .await
        .expect("register");
    db.restart().await;
    assert!(clients.lookup(&sub).await.expect("look up").is_some());
    db.restart().await;
    assert!(clients.promote(&sub).await.expect("promote"));

    db.restart().await;
    flows.insert(&sub).await.expect("store the login");
    db.restart().await;
    assert!(flows.take(&sub).await.expect("take the login").is_some());

    db.restart().await;
    flows
        .insert_consent(&sub, "csrf", identity(&sub), bridge)
        .await
        .expect("store the consent");
    db.restart().await;
    assert!(flows.find_consent(&sub).await.expect("read it").is_some());
    db.restart().await;
    assert!(flows.take_consent(&sub).await.expect("take it").is_some());

    db.restart().await;
    codes
        .insert(
            &sub,
            identity(&sub),
            "challenge".into(),
            REDIRECT.into(),
            sub.clone(),
        )
        .await
        .expect("store the code");
    db.restart().await;
    let code = codes.find(&sub).await.expect("read it").expect("live");
    db.restart().await;
    let minted = refresh
        .redeem(&sessions, &codes, &code, token(), SESSION_TTL)
        .await
        .expect("redeem")
        .expect("the code was live");
    let chains = chains_of(&db.pool, &sub).await;
    db.restart().await;
    let rotated = refresh
        .rotate(&sessions, &minted.refresh_token, token(), SESSION_TTL)
        .await
        .expect("rotate")
        .expect("the token was live");
    db.restart().await;
    assert!(
        refresh
            .revoke(&sessions, &rotated.refresh_token)
            .await
            .expect("revoke")
    );

    let user = identity(&sub);
    db.restart().await;
    let direct = sessions
        .create(&user.sub, &user.email, &user.groups, SESSION_TTL, None)
        .await
        .expect("bespoke login");
    db.restart().await;
    sessions.revoke(direct.id).await.expect("revoke a session");
    db.restart().await;
    refresh
        .end_all_for_sub(&sessions, &sub)
        .await
        .expect("logout");

    assert_eq!(live_grants(&db.pool, &sub).await, (0, 0));
    cleanup_sub(&db.pool, &sub, &chains).await;
    sqlx::query("DELETE FROM oauth_clients WHERE client_id = $1")
        .bind(&sub)
        .execute(&db.pool)
        .await
        .expect("cleanup");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn no_admin_change_fails_on_a_connection_the_restart_broke() {
    let direct = state_pool().await;
    let db = RestartingDb::start().await;
    let gateway = GatewayBuilder::new(EMPTY_YAML)
        .admin("restart-admins", true)
        .repo(Arc::new(PgPermissionsRepo::new(direct.clone())))
        .spawn(db.pool.clone())
        .await;
    let (admin, target) = (subject("restart-admin"), subject("restart-target"));
    let session = gateway
        .sessions
        .create(
            &admin,
            "admin@example.com",
            &["restart-admins".to_owned()],
            SESSION_TTL,
            None,
        )
        .await
        .expect("session");
    // Cached, the bearer check needs no connection: the change comes first.
    gateway.sessions.lookup(session.id).await.expect("live");
    let key = &gateway.auth_config.session_signing_key;
    let bearer = jwt::issue(key, session.id, &admin, SESSION_TTL).expect("jwt");

    db.restart().await;
    let created = no_redirect_client()
        .post(format!("{}/admin/v1/users", gateway.url))
        .bearer_auth(bearer)
        .json(&json!({ "user_sub": target, "user_email": "t@example.com", "groups": [] }))
        .send()
        .await
        .expect("answer");
    let status = created.status();
    let body: serde_json::Value = created.json().await.expect("JSON body");

    if let Some(id) = body["id"].as_str() {
        delete_permissions_audit(&direct, id.parse().expect("uuid")).await;
    }
    for sub in [&target, &admin] {
        delete_permissions_user(&direct, sub).await;
        delete_audit_calls(&direct, sub).await;
        cleanup_sub(&direct, sub, &[]).await;
    }
    assert_eq!(status, StatusCode::CREATED, "{body}");
}
