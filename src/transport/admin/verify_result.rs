use axum::extract::{Extension, Request, State};
use axum::http::header::CONTENT_TYPE;
use axum::response::Response;
use futures::StreamExt;
use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, value::RawValue};
use uuid::Uuid;

use crate::audit::{OutcomeCode, result_digest};
use crate::auth::{Identity, IdentityKind};
use crate::exec::{MAX_RESULT_BYTES, answer_memory::AnswerMemory};

use super::error::AdminError;
use super::middleware::AdminActor;
use super::read_audit::{AdminRead, ReadAuditGuard, ReadScope};
use super::{ReadState, charged};

const BODY_LIMIT: usize = MAX_RESULT_BYTES + 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate<'a> {
    request_id: Uuid,
    #[serde(borrow)]
    rows: &'a RawValue,
}

// Check the outer and row shapes without building a Value tree or rounding
// any cell. The RawValue remains the source of every byte fed to the MAC.
struct Rows;
struct Row;

impl<'de> Deserialize<'de> for Rows {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Array;
        impl<'de> Visitor<'de> for Array {
            type Value = Rows;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an array of rows")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Rows, S::Error> {
                while seq.next_element::<Row>()?.is_some() {}
                Ok(Rows)
            }
        }
        de.deserialize_seq(Array)
    }
}

impl<'de> Deserialize<'de> for Row {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Array;
        impl<'de> Visitor<'de> for Array {
            type Value = Row;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a row array")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Row, S::Error> {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(Row)
            }
        }
        de.deserialize_seq(Array)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Match,
    Mismatch,
    NoDigest,
    HistoricalKeyUnavailable,
}

#[derive(Serialize)]
struct Verification {
    status: Status,
}

pub(super) async fn verify(
    State(state): State<ReadState>,
    Extension(actor): Extension<AdminActor>,
    Extension(identity): Extension<Identity>,
    request: Request,
) -> Result<Response, AdminError> {
    let rid = actor.request_id.as_str();
    if identity.kind != IdentityKind::Sso {
        return Err(AdminError::forbidden().with_request_id(rid));
    }
    let config = state.config.load_full();
    let status = {
        let bytes = read_body(request, rid).await?;
        // Bound serde's scratch space before parsing, even for a candidate
        // with pathological nesting or an enormous unknown field name.
        let memory = AnswerMemory::current();
        if let Some(memory) = &memory {
            memory
                .at_least(bytes.capacity().saturating_add(bytes.len()))
                .map_err(|full| AdminError::no_memory(full).with_request_id(rid))?;
        }
        let candidate: Candidate<'_> = serde_json::from_slice(&bytes).map_err(|_| bad_body(rid))?;
        serde_json::from_str::<Rows>(candidate.rows.get()).map_err(|_| bad_body(rid))?;
        let subject = candidate.request_id.to_string();
        let scope = json!({ "request_id": subject });
        let audit = ReadAuditGuard::arm(
            &state.state_db,
            &state.detached,
            &actor,
            AdminRead::VerifyResult,
            ReadScope {
                request: Some(&scope),
                ..ReadScope::default()
            },
        );
        let verification = async {
            let evidence = crate::state::audit::select_result_evidence(&state.state_db, &subject)
                .await
                .map_err(|error| {
                    tracing::error!(
                        request_id = rid,
                        cause = %crate::state::connect_error_class(&error),
                        "audit result evidence lookup failed"
                    );
                    AdminError::internal().with_request_id(rid)
                })?;
            let status = match evidence {
                None => Status::NoDigest,
                Some((id, bytes)) => {
                    let tag = result_digest::validate_format(&bytes)
                        .map_err(|_| AdminError::internal().with_request_id(rid))?;
                    match config.logging.result_keys.get(&id) {
                        None => Status::HistoricalKeyUnavailable,
                        Some(key)
                            if result_digest::verify(
                                &candidate.request_id,
                                key,
                                tag,
                                candidate.rows,
                            ) =>
                        {
                            Status::Match
                        }
                        Some(_) => Status::Mismatch,
                    }
                }
            };
            Ok::<_, AdminError>(status)
        }
        .await;
        audit
            .complete(if verification.is_ok() {
                OutcomeCode::Success
            } else {
                OutcomeCode::Internal
            })
            .await?;
        verification?
    };
    charged(Verification { status }, rid)
}

fn bad_body(rid: &str) -> AdminError {
    AdminError::invalid("expected a JSON request_id UUID and an array of row arrays")
        .with_request_id(rid)
}

async fn read_body(request: Request, rid: &str) -> Result<Vec<u8>, AdminError> {
    if !request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.split(';').next())
        .is_some_and(|h| h.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(bad_body(rid));
    }
    let mut stream = request.into_body().into_data_stream();
    let mut bytes = Vec::new();
    let memory = AnswerMemory::current();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| bad_body(rid))?;
        let total = bytes.len().saturating_add(chunk.len());
        if total > BODY_LIMIT {
            return Err(AdminError::payload_too_large().with_request_id(rid));
        }
        let old: usize = bytes.capacity();
        let capacity = if total > old {
            total.max(old.saturating_mul(2)).min(BODY_LIMIT)
        } else {
            old
        };
        if let Some(memory) = &memory {
            // Account for the old allocation during growth and the in-flight frame.
            let replaced = if capacity > old { old } else { 0 };
            memory
                .at_least(capacity + replaced + chunk.len())
                .map_err(|full| AdminError::no_memory(full).with_request_id(rid))?;
        }
        if capacity > old {
            bytes.reserve_exact(capacity - bytes.len());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
