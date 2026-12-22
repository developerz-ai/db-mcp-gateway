//! Request and response shapes for `/admin/v1/grants`.
//!
//! Both request DTOs declare `#[serde(deny_unknown_fields)]` so an attempt to
//! sneak unsupported fields through (e.g. a hypothetical `priority` knob the
//! spec deliberately rejected — see [spec 12 §"Two sources, one engine"])
//! produces `400 invalid_request` at parse time. Same DSN-rejection
//! discipline as the databases endpoint: the handler never sees an unknown
//! field, so it can't be logged or echoed.

use chrono::{DateTime, Utc};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::authz::ConstraintsPatch;
use crate::authz::patch::present;
use crate::config::Constraints;
use crate::state::permissions::{Page, PermissionsGrant};

/// `GrantTarget` is an XOR in the storage schema (migration 0004's
/// `permissions_grants_target_xor_wildcard_check`): exactly one of
/// `database_id` (Specific) or `(server, db_name_wildcard=true)` (Wildcard).
/// The DTO models BOTH branches as optional fields so the JSON shape stays
/// close to spec 12's request example; the handler picks the right variant
/// via [`super::validation::parse_grant_target`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateGrantRequest {
    pub user_id: Uuid,
    #[serde(default)]
    pub database_id: Option<Uuid>,
    #[serde(default)]
    pub server: Option<String>,
    /// Only valid when `server` is set and `database_id` is absent. The
    /// validator enforces this; the storage CHECK is the safety net.
    #[serde(default)]
    pub db_name_wildcard: Option<bool>,
    pub action: String,
    /// `Constraints` itself uses `deny_unknown_fields` (see #16's typo work
    /// in `src/config/schema.rs`), so a misspelled key inside this nested
    /// object surfaces with serde's standard error envelope rather than
    /// being silently accepted.
    #[serde(default)]
    pub constraints: Constraints,
    /// Evaluation ignores the grant from this instant on. Must be in the
    /// future when given; absent never expires.
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// PATCH only touches the **mutable** fields. The target (Specific vs
/// Wildcard) is the grant's identity — changing it would functionally be a
/// different grant. To re-target, callers DELETE then POST. The body may repeat
/// owner and target as they are, so that what `GET` answers can be edited and
/// sent back; naming others is `400 invalid_request`
/// ([`super::validation::unmoved`]), or a grant meant to be narrowed would be
/// answered `200` and stay as wide as it was.
///
/// `constraints` is a per-key patch merged onto the stored object: a key the
/// body leaves out keeps its value, so a PATCH can never loosen a constraint
/// it did not name.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateGrantRequest {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub constraints: Option<ConstraintsPatch>,
    /// Tri-state: absent keeps it, `null` clears it (never expires), a
    /// timestamp sets it.
    #[serde(default, deserialize_with = "present")]
    pub expires_at: Option<Option<DateTime<Utc>>>,
    /// Optimistic-concurrency precondition: 409 if the row's `updated_at`
    /// differs.
    #[serde(default)]
    pub expected_updated_at: Option<DateTime<Utc>>,
    /// The grant's own, these five: `null` is a value like any other.
    #[serde(default, deserialize_with = "present")]
    pub id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "present")]
    pub user_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "present")]
    pub database_id: Option<Option<Uuid>>,
    #[serde(default, deserialize_with = "present")]
    pub server: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    pub db_name_wildcard: Option<Option<bool>>,
    #[serde(default, rename = "expired")]
    pub _expired: IgnoredAny,
    #[serde(default, rename = "created_at")]
    pub _created_at: IgnoredAny,
    #[serde(default, rename = "updated_at")]
    pub _updated_at: IgnoredAny,
}

/// Public response shape. Mirrors `permissions_grants` rows; storage carries
/// no credentials by design (#47), so DTO can't leak any.
#[derive(Debug, Serialize)]
pub struct GrantResponse {
    pub id: Uuid,
    pub user_id: Uuid,
    /// Set when `target` is `Specific`; `None` for `Wildcard` grants.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub database_id: Option<Uuid>,
    /// Set when `target` is `Wildcard`; `None` for `Specific` grants.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    pub db_name_wildcard: bool,
    pub action: String,
    pub constraints: JsonValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    /// Past `expires_at`: still listed, no longer evaluated.
    pub expired: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<PermissionsGrant> for GrantResponse {
    fn from(g: PermissionsGrant) -> Self {
        let (server, database_id, db_name_wildcard) = g.target.columns();
        let expired = g.expires_at.is_some_and(|at| Utc::now() >= at);
        Self {
            id: g.id,
            user_id: g.user_id,
            database_id,
            server: server.map(str::to_string),
            db_name_wildcard,
            action: g.action.as_db_str().to_string(),
            constraints: g.constraints,
            expires_at: g.expires_at,
            expired,
            created_at: g.created_at,
            updated_at: g.updated_at,
        }
    }
}

/// `?user_id=&database_id=` filter for `GET /admin/v1/grants`, plus the shared
/// `?limit=&offset=` pagination window. Bad UUIDs surface via Axum's `Query`
/// rejection — translated to `invalid_request` by the handler.
///
/// All four fields sit at the top level rather than pulling `limit`/`offset`
/// in via `#[serde(flatten)] PageQuery`: serde documents that
/// `deny_unknown_fields` is silently disabled by `flatten` (unknown keys leak
/// through into the flattened map), which would let a typo like `?usr_id=`
/// bypass the stable `invalid_request` rejection. Keep it inline so the
/// unknown-field guard actually fires.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListGrantsQuery {
    #[serde(default)]
    pub user_id: Option<Uuid>,
    #[serde(default)]
    pub database_id: Option<Uuid>,
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

impl ListGrantsQuery {
    /// Build the validated pagination window at the transport boundary — same
    /// clamp/default semantics as [`super::super::page_query::PageQuery::to_page`].
    pub fn to_page(&self) -> Page {
        Page::new(self.limit, self.offset)
    }
}
