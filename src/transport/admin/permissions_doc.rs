//! `GET /admin/v1/permissions/export` — the effective permissions, YAML ∪
//! DB, as one document — and `POST /admin/v1/permissions/diff`, a desired
//! document compared against it. Both read-only; each audited before its
//! response (`admin.permissions_export` / `admin.permissions_diff`).

use std::fmt;
use std::sync::Arc;

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, State};
use axum::response::Response;
use chrono::{DateTime, Utc};
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value as JsonValue;

use crate::config::schema::{REASON_PATTERN_MAX_BYTES, ReasonPattern, Subject};
use crate::config::{ConfigFile, Grant};
use crate::exec::answer_memory::{AnswerMemory, Checkpoint, Full};
use crate::state::permissions::LiveGrant;
use crate::state::permissions::pg::export::{all_live_grants, owned_grant_bytes};

use super::error::AdminError;
use super::grant_view::{Each, Origin, Unusable, grant_json, source_bytes, usable_grants};
use super::middleware::AdminActor;
use super::permissions_diff::{Diff, Entry, POSTED_BYTES, bare_bytes};
use super::permissions_diff::{desired_entry, entry, entry_bytes};
use super::read_audit::{AdminRead, ReadScope, audit_read};
use super::validation::{invalid_body, store_error};
use super::{ReadState, charged};

/// Body limit of `POST /admin/v1/permissions/diff`: an export of 10,000
/// grants with full constraints, with room to spare, where every other admin
/// body is one record. The only bound on a diff beside the memory it is charged
/// for: a grant count limit that followed the store's size refused an export
/// once a grant was revoked from a store past it. It also bounds what is not
/// charged while a document is read: the body itself, and the parser's buffer
/// for the one text with escapes in it that it is decoding.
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
    let before = Checkpoint::here();
    let rows = all_live_grants(&state.state_db)
        .await
        .map_err(|err| store_error("export grants", err, rid))?;
    Effective::new(config, rows, &before)
        .map_err(|full| AdminError::no_memory(full).with_request_id(rid))
}

impl Effective {
    /// Of `rows`, charged since `before`, only what is left stays charged.
    fn new(
        config: Arc<ConfigFile>, rows: Vec<(String, LiveGrant)>, before: &Checkpoint,
    ) -> Result<Self, Full> {
        // Reserve space before decoding, while the stored JSON is still held.
        for (_, row) in &rows {
            if let Some(source) = row.constraints.get("reason_pattern").and_then(JsonValue::as_str)
                && source.len() <= REASON_PATTERN_MAX_BYTES
            {
                AnswerMemory::charge(ReasonPattern::RETAINED_BYTES + source_bytes(source))?;
            }
        }
        let (db, unusable) = usable_grants(rows, Utc::now());
        let db = db.into_iter();
        let effective = Self {
            config,
            db: db.map(|(id, sub, g)| (id, Subject::User(sub), g)).collect(),
            unusable,
        };
        before.keep(effective.stored_bytes())?;
        Ok(effective)
    }

    /// What is left of the rows, also once they are entries.
    fn stored_bytes(&self) -> usize {
        let db = self.db.iter();
        let db = db.map(|(_, subject, g)| {
            bare_bytes(subject, &g.server, &g.database) + g.constraints.reason_patterns.as_slice()
                .iter().map(|pattern| ReasonPattern::RETAINED_BYTES + source_bytes(pattern.source()))
                .sum::<usize>()
        });
        let unusable = self
            .unusable
            .iter()
            .map(|grant| owned_grant_bytes(&grant.0));
        db.sum::<usize>() + unusable.sum::<usize>()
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
        let yaml = self.yaml().map(|(subject, grant)| {
            let entry = entry(subject.clone(), grant.clone());
            AnswerMemory::charge(entry_bytes(&entry)).map(|()| entry)
        });
        let mut entries = yaml.collect::<Result<Vec<_>, _>>()?;
        entries.reserve_exact(self.db.len());
        entries.extend(self.db.into_iter().map(|(_, s, g)| entry(s, g)));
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
    pub grants: Desired,
    /// Ignored; present so an export posts back unchanged.
    #[serde(default, rename = "generated_at")]
    pub _generated_at: Option<DateTime<Utc>>,
    #[serde(default, rename = "unusable")]
    pub _unusable: IgnoredAny,
}

/// The grants of a posted document as entries, each charged as it is read, or
/// what is wrong with the first that is: nothing after it is kept or charged,
/// so that it is told whatever follows.
#[derive(Debug)]
pub struct Desired(Result<Vec<Entry>, String>);

impl<'de> Deserialize<'de> for Desired {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Grants;

        impl<'de> Visitor<'de> for Grants {
            type Value = Desired;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of grants")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut grants: A) -> Result<Desired, A::Error> {
                let mut entries = Vec::new();
                while let Some(doc) = grants.next_element()? {
                    let entry = match desired_entry(doc) {
                        Ok(entry) => entry,
                        Err(wrong) => {
                            while grants.next_element::<IgnoredAny>()?.is_some() {}
                            let wrong = format!("grants[{}]: {wrong}", entries.len());
                            return Ok(Desired(Err(wrong)));
                        }
                    };
                    // Names and reason sources were charged as each was read.
                    AnswerMemory::charge(POSTED_BYTES)
                        .map_err(|_| de::Error::custom("no memory for the grants"))?;
                    entries.push(entry);
                }
                Ok(Desired(Ok(entries)))
            }
        }

        deserializer.deserialize_seq(Grants)
    }
}

pub async fn diff_document(
    State(state): State<ReadState>,
    Extension(actor): Extension<AdminActor>,
    body: Result<Json<DiffRequest>, JsonRejection>,
) -> Result<Response, AdminError> {
    let rid = actor.request_id.as_str();
    let Json(body) = body.map_err(|rejection| invalid_body(&rejection, rid))?;
    let Desired(desired) = body.grants;
    let desired = desired.map_err(|msg| AdminError::invalid(msg).with_request_id(rid))?;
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
