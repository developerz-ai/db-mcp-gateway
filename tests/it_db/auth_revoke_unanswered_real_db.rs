//! A revoke whose COMMIT lands without an answer: the caller gets an error, and
//! the replica that sent it must not go on serving the sessions from its cache.
//! Over HTTP, for each way to revoke, with a proxy that loses the reply.
//!
//! `#[serial_test::parallel(world)]`: every test touches only rows of its own
//! uniquely-named subjects.

use std::sync::Arc;

use db_mcp_gateway::auth::jwt;
use db_mcp_gateway::auth::oauth::RefreshTokens;
use db_mcp_gateway::state::permissions::PermissionsSeed;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use reqwest::{RequestBuilder, StatusCode};
use serde_json::json;
use sqlx::PgPool;

use crate::auth_commit_outcome_real_db::{CommitProxy, Fault, subject};
use crate::auth_state_db_stall::pool_through;
use crate::common::cleanup::{delete_permissions_audit, delete_permissions_user};
use crate::common::env::{state_db_url, state_pool};
use crate::common::gateway::{EMPTY_YAML, GatewayBuilder, TestGateway, no_redirect_client};
use crate::oauth_revoke_race_real_db::{
    CHAIN_TTL, SESSION_TTL, chains_of, cleanup_sub, identity, live_grants, token,
};

const ADMINS: &str = "unanswered-admins";

struct Harness {
    proxy: CommitProxy,
    gateway: TestGateway,
    behind_proxy: PgPool,
    direct: PgPool,
    http: reqwest::Client,
}

/// One signed-in subject.
struct SignedIn {
    sub: String,
    bearer: String,
    refresh_token: String,
}

impl Harness {
    async fn start() -> Self {
        let direct = state_pool().await;
        let proxy = CommitProxy::start().await;
        let behind_proxy = pool_through(&state_db_url(), proxy.addr, 5).await;
        let gateway = GatewayBuilder::new(EMPTY_YAML)
            .admin(ADMINS, true)
            .repo(Arc::new(PgPermissionsRepo::new(direct.clone())))
            .db_login_stores(&behind_proxy)
            .spawn(behind_proxy.clone())
            .await;
        Self {
            proxy,
            gateway,
            behind_proxy,
            direct,
            http: no_redirect_client(),
        }
    }

    async fn sign_in(&self, tag: &str, group: &str) -> SignedIn {
        let mut identity = identity(&subject(tag));
        identity.groups = vec![group.to_owned()];
        let sub = identity.sub.clone();
        let minted = RefreshTokens::with_db(self.behind_proxy.clone(), CHAIN_TTL)
            .mint(&self.gateway.sessions, identity, token(), SESSION_TTL)
            .await
            .expect("mint");
        let key = &self.gateway.auth_config.session_signing_key;
        SignedIn {
            bearer: jwt::issue(key, minted.session.id, &sub, SESSION_TTL).expect("jwt"),
            refresh_token: minted.refresh_token,
            sub,
        }
    }

    fn post(&self, path: &str) -> RequestBuilder {
        self.http.post(format!("{}{path}", self.gateway.url))
    }

    /// What a call with this bearer is answered.
    async fn call(&self, bearer: &str) -> StatusCode {
        let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        let request = self.post("/mcp").bearer_auth(bearer).json(&list);
        request.send().await.expect("answer").status()
    }

    /// Send `revoke` and lose the answer to its COMMIT. The bearer worked a
    /// moment before, from the cache, and is refused on the very next call.
    async fn assert_refused_after(&self, user: &SignedIn, revoke: RequestBuilder) {
        assert_eq!(self.call(&user.bearer).await, StatusCode::OK);
        self.proxy.arm(Fault::ReplyLost);
        let answer = revoke.send().await.expect("answer").status();
        self.proxy.assert_fired();
        assert!(answer.is_server_error(), "outcome unknown, got {answer}");
        assert_eq!(self.call(&user.bearer).await, StatusCode::UNAUTHORIZED);
        assert_eq!(live_grants(&self.direct, &user.sub).await, (0, 0));
    }

    async fn forget(&self, user: &SignedIn) {
        let chains = chains_of(&self.direct, &user.sub).await;
        cleanup_sub(&self.direct, &user.sub, &chains).await;
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_logout_whose_answer_is_lost_ends_the_bearer_here_at_once() {
    let h = Harness::start().await;
    let user = h.sign_in("unanswered-logout", "engineers").await;
    let logout = h.post("/auth/logout").bearer_auth(&user.bearer);
    h.assert_refused_after(&user, logout).await;
    h.forget(&user).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_token_revoke_whose_answer_is_lost_ends_the_bearer_here_at_once() {
    let h = Harness::start().await;
    let user = h.sign_in("unanswered-revoke", "engineers").await;
    let revoke = h.post("/revoke").form(&[("token", &user.refresh_token)]);
    h.assert_refused_after(&user, revoke).await;
    h.forget(&user).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_admin_revoke_whose_answer_is_lost_ends_the_bearer_here_at_once() {
    let h = Harness::start().await;
    let user = h.sign_in("unanswered-admin-target", "engineers").await;
    let admin = h.sign_in("unanswered-admin", ADMINS).await;
    let target = PgPermissionsRepo::new(h.direct.clone())
        .upsert_user(&user.sub, "target@example.com", &[])
        .await
        .expect("target user");
    let path = format!("/admin/v1/users/{}/revoke-sessions", target.id);
    let revoke = h.post(&path).bearer_auth(&admin.bearer);
    h.assert_refused_after(&user, revoke).await;

    delete_permissions_audit(&h.direct, target.id).await;
    for one in [&user, &admin] {
        delete_permissions_user(&h.direct, &one.sub).await;
        h.forget(one).await;
    }
}

/// A revoke the state DB refused changed nothing: the bearer goes on working.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_logout_that_never_reached_its_commit_signs_nobody_out() {
    let h = Harness::start().await;
    let user = h.sign_in("unanswered-lost", "engineers").await;
    assert_eq!(h.call(&user.bearer).await, StatusCode::OK);
    h.proxy.arm(Fault::Lost);
    let logout = h.post("/auth/logout").bearer_auth(&user.bearer);
    let answer = logout.send().await.expect("answer").status();
    h.proxy.assert_fired();
    assert_eq!(answer, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.call(&user.bearer).await, StatusCode::OK);
    h.forget(&user).await;
}
