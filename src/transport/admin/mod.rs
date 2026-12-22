//! `/admin/v1/*` — admin API (#52).
//!
//! Mounted only when `config_file.admin.enabled` is true; otherwise the entire
//! `/admin/*` path is 404. Spec 12 §"Admin API".
//!
//! Layer order on each route:
//!  1. `bearer_auth` (existing) — verifies the gateway-issued session JWT and
//!     injects `Identity` into request extensions.
//!  2. `require_admin_group` (this module) — confirms `Identity.groups` carries
//!     the configured admin group and stashes [`AdminActor`] for handlers.
//!     The actor's `permissions_users` row (inserted if absent, never
//!     rewritten) is deferred to mutation handlers so it is written in the
//!     same transaction as the audit row.
//!
//! Every write commits a `permissions_audit` row in the same transaction as
//! the data write ([`audited_tx`]). Audit failure rolls back. CLAUDE.md
//! non-negotiable #4.

pub mod audit_calls;
mod audited_tx;
pub mod databases;
pub mod error;
pub mod explain;
mod grant_view;
pub mod grants;
pub mod middleware;
pub mod openapi;
pub mod page_query;
mod payload;
mod permissions_diff;
pub mod permissions_doc;
mod read_audit;
pub mod users;
mod validation;

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use axum::body::HttpBody;
use axum::extract::DefaultBodyLimit;
use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use axum::middleware as axum_mw;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use sqlx::PgPool;

use crate::auth::SessionStore;
use crate::authz::PermissionsCache;
use crate::config::{AdminGroup, ConfigFile};
use crate::exec::answer_memory::AnswerMemory;
use crate::state::permissions::PermissionsRepo;
use crate::transport::limit;

use self::databases::DatabasesState;
use self::grants::GrantsState;
use self::middleware::{AdminMiddlewareState, require_admin_group};
use self::users::UsersState;

/// Everything the admin API needs from the gateway.
#[derive(Debug, Clone)]
pub struct AdminDeps {
    /// SSO group the caller must carry.
    pub group: AdminGroup,
    pub repo: Arc<dyn PermissionsRepo>,
    pub state_db: PgPool,
    /// A committed change drops the affected cached grant sets on this
    /// replica (other replicas hear it over `NOTIFY`) — spec 12 §"Cache
    /// invalidation".
    pub cache: PermissionsCache,
    /// For `POST /admin/v1/users/{id}/revoke-sessions`.
    pub sessions: SessionStore,
    /// `admin.session_max_age_secs`: older sessions get `session_too_old`
    /// (403) to bound admin-group staleness. `None` = no cap.
    pub max_session_age: Option<Duration>,
    /// Server names the gateway config declares — the only legal targets of
    /// a wildcard grant or a database registration.
    pub known_servers: Arc<[String]>,
    /// The live config: a database registration must name a database the
    /// config declares *now*, not at boot — a reload can add or drop one.
    pub config: Arc<ArcSwap<ConfigFile>>,
}

/// State of the audited read routes (explain, export/diff, audit stream).
#[derive(Debug, Clone)]
pub struct ReadState {
    pub repo: Arc<dyn PermissionsRepo>,
    pub state_db: PgPool,
    pub config: Arc<ArcSwap<ConfigFile>>,
}

/// Build the `/admin/v1/*` router. Returned router is unmounted; the caller
/// (`transport::router`) merges it into the top-level app and stacks
/// `bearer_auth` over it. Each entity family is its own `Router` with its own
/// state; they share the single `require_admin_group` layer.
pub fn router(deps: AdminDeps) -> Router {
    let AdminDeps {
        group,
        repo,
        state_db,
        cache,
        sessions,
        max_session_age,
        known_servers,
        config,
    } = deps;
    let mw_state = AdminMiddlewareState {
        admin_group: group,
        max_session_age,
    };
    let users_routes = Router::new()
        .route("/admin/v1/users", post(users::create).get(users::list))
        .route(
            "/admin/v1/users/{id}",
            get(users::get_one)
                .patch(users::patch)
                .delete(users::delete),
        )
        .route(
            "/admin/v1/users/{id}/revoke-sessions",
            post(users::revoke_sessions),
        )
        .with_state(UsersState {
            repo: repo.clone(),
            state_db: state_db.clone(),
            cache: cache.clone(),
            sessions,
        });
    let databases_routes = Router::new()
        .route(
            "/admin/v1/databases",
            post(databases::create).get(databases::list),
        )
        .route(
            "/admin/v1/databases/{id}",
            get(databases::get_one)
                .patch(databases::patch)
                .delete(databases::delete),
        )
        .with_state(DatabasesState {
            repo: repo.clone(),
            state_db: state_db.clone(),
            cache: cache.clone(),
            known_servers: known_servers.clone(),
            config: config.clone(),
        });
    let read_routes = Router::new()
        .route("/admin/v1/explain", post(explain::explain))
        .route("/admin/v1/permissions/export", get(permissions_doc::export))
        .route(
            "/admin/v1/permissions/diff",
            post(permissions_doc::diff_document)
                .layer(DefaultBodyLimit::max(permissions_doc::DIFF_BODY_LIMIT)),
        )
        .route("/admin/v1/audit/calls", get(audit_calls::stream))
        .with_state(ReadState {
            repo: repo.clone(),
            state_db: state_db.clone(),
            config,
        });
    let grants_routes = Router::new()
        .route("/admin/v1/grants", post(grants::create).get(grants::list))
        .route(
            "/admin/v1/grants/batch",
            post(grants::batch).layer(DefaultBodyLimit::max(grants::BATCH_BODY_LIMIT)),
        )
        .route(
            "/admin/v1/grants/{id}",
            get(grants::get_one)
                .patch(grants::patch)
                .delete(grants::delete),
        )
        .with_state(GrantsState {
            repo,
            state_db,
            cache,
            known_servers,
        });

    Router::new()
        .merge(users_routes)
        .merge(databases_routes)
        .merge(grants_routes)
        .merge(read_routes)
        .route("/admin/v1/openapi.json", get(openapi::document))
        .route_layer(axum_mw::from_fn_with_state(mw_state, require_admin_group))
}

/// `answer` as a response, for a list or a document that can be large: charged
/// to its caller until it is read, as what a tool answers is (spec 03 §Resource
/// safety). `Err` is the refusal to send instead, where there is no room for it:
/// an audited read asks before it writes its row. Not for a write, whose
/// answer is one row and may not be refused.
fn charged(answer: &impl Serialize, request_id: &str) -> Result<Response, Box<Response>> {
    let response = Json(answer).into_response();
    let bytes = response.body().size_hint().lower();
    let charge = AnswerMemory::current()
        .map(|memory| memory.at_least(usize::try_from(bytes).unwrap_or(usize::MAX)));
    match charge {
        Some(Err(full)) => Err(Box::new(limit::no_memory_for_admin(full, request_id))),
        _ => Ok(response),
    }
}

/// Admin bodies carry subjects, emails and grant sets: no shared or browser
/// cache may keep one. `transport::router` maps every admin response through
/// it, outermost, so each refusal carries the header too.
pub(super) async fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
