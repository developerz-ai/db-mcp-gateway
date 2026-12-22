//! `GET /admin/v1/permissions/export` — the effective permissions, YAML ∪
//! DB, as one document — and `POST /admin/v1/permissions/diff`, a desired
//! document compared against it. Both read-only; each audited before its
//! response (`admin.permissions_export` / `admin.permissions_diff`).

use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde::de::IgnoredAny;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value as JsonValue;

use crate::config::schema::Subject;
use crate::config::{ConfigFile, Grant};
use crate::exec::answer_memory::Full;
use crate::state::permissions::LiveGrant;
use crate::state::permissions::pg::export::all_live_grants;

use super::error::AdminError;
use super::grant_view::{Each, Origin, Unusable, grant_json, usable_grants};
use super::middleware::AdminActor;
use super::permissions_diff::{Desired, Diff, Entry, charged_entry, entry};
use super::read_audit::{AdminRead, ReadScope, audit_read};
use super::validation::{invalid_body, store_error};
use super::{ReadState, charged};

/// Body limit of `POST /admin/v1/permissions/diff`: an export of 10,000
/// grants with full constraints, with room to spare, where every other admin
/// body is one record. The only bound on a diff beside the memory it is charged
/// for: a grant count limit that followed the store's size refused an export
/// once a grant was revoked from a store past it.
pub(super) const DIFF_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// Every grant evaluation can use: YAML blocks, then every live DB grant
/// (expired ones included, flagged — they are rows an operator still owns).
/// `unusable` are the rows it cannot use, listed apart: no document can ask
/// for one, so they take no part in a comparison.
struct Effective {
    config: Arc<ConfigFile>,
    db: Vec<(uuid::Uuid, Subject, Grant)>,
    unusable: Vec<Unusable>,
}

async fn load_effective(state: &ReadState, rid: &str) -> Result<Effective, AdminError> {
    let config = state.config.load_full();
    let rows = all_live_grants(&state.state_db)
        .await
        .map_err(|err| store_error("export grants", err, rid))?;
    Ok(Effective::new(config, rows))
}

impl Effective {
    fn new(config: Arc<ConfigFile>, rows: Vec<(String, LiveGrant)>) -> Self {
        let (db, unusable) = usable_grants(rows, Utc::now());
        let db = db.into_iter();
        Self {
            config,
            db: db.map(|(id, sub, g)| (id, Subject::User(sub), g)).collect(),
            unusable,
        }
    }

    fn yaml(&self) -> impl Iterator<Item = (&Subject, &Grant)> + Clone {
        let blocks = self.config.permissions.iter();
        blocks.flat_map(|p| p.grants.iter().map(move |g| (&p.subject, g)))
    }

    fn len(&self) -> usize {
        self.yaml().count() + self.db.len() + self.unusable.len()
    }

    fn document(&self, now: DateTime<Utc>) -> impl Iterator<Item = JsonValue> + Clone {
        let yaml = self
            .yaml()
            .map(move |(subject, grant)| grant_json(Origin::Yaml, subject, grant, now));
        let db = self
            .db
            .iter()
            .map(move |(id, subject, grant)| grant_json(Origin::Db(*id), subject, grant, now));
        yaml.chain(db)
    }

    /// What a comparison takes, and what it leaves out.
    fn into_entries(self) -> Result<(Vec<Entry>, Vec<Unusable>), Full> {
        let yaml = self.yaml().map(|(s, g)| entry(s, g));
        let db = self.db.iter().map(|(_, s, g)| entry(s, g));
        let entries = yaml
            .chain(db)
            .map(charged_entry)
            .collect::<Result<_, _>>()?;
        Ok((entries, self.unusable))
    }
}

struct Export {
    effective: Effective,
    now: DateTime<Utc>,
}

impl Serialize for Export {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut document = serializer.serialize_map(Some(3))?;
        document.serialize_entry("generated_at", &self.now)?;
        document.serialize_entry("grants", &Each(self.effective.document(self.now)))?;
        document.serialize_entry("unusable", &self.effective.unusable)?;
        document.end()
    }
}

pub async fn export(
    State(state): State<ReadState>,
    Extension(actor): Extension<AdminActor>,
) -> Result<Response, AdminError> {
    let rid = actor.request_id.as_str();
    let effective = load_effective(&state, rid).await?;
    let scope = ReadScope {
        row_count: i64::try_from(effective.len()).ok(),
        ..ReadScope::default()
    };
    let now = Utc::now();
    let response = charged(Export { effective, now }, rid)?;
    audit_read(&state.state_db, &actor, AdminRead::Export, scope).await?;
    Ok(response)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffRequest {
    pub grants: Vec<Desired>,
    /// Ignored; present so an export posts back unchanged.
    #[serde(default, rename = "generated_at")]
    pub _generated_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "unusable")]
    pub _unusable: IgnoredAny,
}

pub async fn diff_document(
    State(state): State<ReadState>,
    Extension(actor): Extension<AdminActor>,
    body: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Response, AdminError> {
    let rid = actor.request_id.as_str();
    let Json(body) = body.map_err(|rejection| invalid_body(&rejection, rid))?;
    let desired = body
        .grants
        .into_iter()
        .enumerate()
        .map(|(i, Desired(entry))| {
            entry.map_err(|msg| {
                AdminError::invalid(format!("grants[{i}]: {msg}")).with_request_id(rid)
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let effective = load_effective(&state, rid).await?;
    let scope = ReadScope {
        row_count: i64::try_from(effective.len()).ok(),
        ..ReadScope::default()
    };
    let (current, unusable) = effective
        .into_entries()
        .map_err(|full| AdminError::no_memory(full).with_request_id(rid))?;
    let response = charged(Diff::new(current, desired, unusable), rid)?;
    audit_read(&state.state_db, &actor, AdminRead::Diff, scope).await?;
    Ok(response)
}

#[cfg(test)]
#[path = "permissions_doc_tests.rs"]
mod tests;
