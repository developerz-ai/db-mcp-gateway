//! Request-local handoff from authorization to completion and cancellation.

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use crate::audit::AuditRow;
use crate::authz::loader::GrantSnapshot;
use crate::authz::{GrantSource, MatchedGrant};
use crate::config::{ConfigFile, Grant, shown};

tokio::task_local! {
    pub(super) static CAPTURE: Capture;
    pub(in crate::tools) static SNAPSHOT: Arc<GrantSnapshot>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision {
    pub grants: Value,
    pub version: Value,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Capture {
    pub approved: Arc<Mutex<Option<Decision>>>,
    candidates: RefCell<Vec<Value>>,
}

pub(crate) fn reference(
    config: &ConfigFile,
    db_grants: &[Grant],
    held: MatchedGrant<'_>,
) -> Option<Value> {
    match held.source {
        GrantSource::Db(i) => SNAPSHOT
            .try_with(|snapshot| {
                if !std::ptr::eq(snapshot.grants.as_slice(), db_grants) {
                    return None;
                }
                snapshot
                    .ids
                    .get(i)
                    .map(|id| json!({"source":"dynamic", "grant_id":id}))
            })
            .ok()
            .flatten(),
        GrantSource::Yaml(subject) => {
            let (block, permission) = config
                .permissions
                .iter()
                .enumerate()
                .find(|(_, p)| std::ptr::eq(&p.subject, subject))?;
            let position = permission
                .grants
                .iter()
                .position(|g| std::ptr::eq(g, held.grant))?;
            Some(json!({
                "source":"yaml", "subject_kind":if permission.group().is_some() {"group"} else {"user"},
                "subject_name":shown(subject.name()), "server":shown(&held.grant.server),
                "database":shown(&held.grant.database), "action":held.grant.action.as_str(),
                "block":block, "position":position
            }))
        }
    }
}

pub(crate) fn evaluated(config: &ConfigFile, grants: Vec<Value>) -> Decision {
    let revision = SNAPSHOT
        .try_with(|snapshot| snapshot.revision.clone())
        .ok()
        .flatten();
    Decision {
        grants: Value::Array(grants),
        version: json!({"yaml":config.permissions_revision, "dynamic":revision}),
    }
}

pub(crate) fn approve(decision: Decision) {
    let _ = CAPTURE.try_with(|capture| {
        *capture
            .approved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(decision);
    });
}

pub(crate) fn clear() {
    let _ = CAPTURE.try_with(|capture| {
        capture
            .approved
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
    });
}

pub(crate) fn checkpoint(mut decision: Decision, phase: &str) -> (Decision, i32, Value) {
    let mut durable = decision.version.clone();
    durable["phase"] = json!(phase);
    let mut phases =
        CAPTURE
            .try_with(|capture| {
                let previous = capture
                    .approved
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                previous.as_ref().map(|previous| {
            previous.version["phases"].as_array().cloned().unwrap_or_else(|| vec![json!({
                "phase":"initial", "grants":previous.grants, "version":previous.version
            })])
        }).unwrap_or_default()
            })
            .unwrap_or_default();
    let step = i32::try_from(phases.len()).unwrap_or(i32::MAX);
    phases.push(json!({"phase":phase, "grants":decision.grants, "version":decision.version}));
    decision.version["phases"] = json!(phases);
    (decision, step, durable)
}

pub(crate) fn contribute(references: impl IntoIterator<Item = Value>) {
    let _ = CAPTURE.try_with(|capture| capture.candidates.borrow_mut().extend(references));
}

pub(crate) fn approve_discovery(config: &ConfigFile) {
    let _ = CAPTURE.try_with(|capture| {
        let mut grants = capture.candidates.take();
        grants.sort_by_cached_key(Value::to_string);
        grants.dedup();
        approve(evaluated(config, grants));
    });
}

impl Decision {
    pub(crate) fn merge(&mut self, other: &Self) {
        if let (Some(grants), Some(other)) = (self.grants.as_array_mut(), other.grants.as_array()) {
            for grant in other {
                if !grants.contains(grant) {
                    grants.push(grant.clone());
                }
            }
        }
    }

    pub(super) fn apply(&self, row: &mut AuditRow) {
        row.authorization_grants = Some(self.grants.clone());
        row.permissions_version = Some(self.version.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn durable_checkpoints_contain_only_their_own_phase() {
        CAPTURE
            .scope(Capture::default(), async {
                let initial = Decision {
                    grants: json!(["initial"]),
                    version: json!({"yaml":"a"}),
                };
                approve(initial);
                let candidate = Decision {
                    grants: json!(["next"]),
                    version: json!({"yaml":"b"}),
                };
                let (completion, step, durable) = checkpoint(candidate.clone(), "fence");
                assert_eq!(step, 1);
                assert_eq!(durable["phase"], "fence");
                assert!(durable.get("phases").is_none());
                assert_eq!(durable["yaml"], "b");
                assert_eq!(completion.version["phases"].as_array().unwrap().len(), 2);
                approve(completion);
                let (completion, step, durable) = checkpoint(candidate, "send_candidate");
                assert_eq!(step, 2);
                assert!(durable.get("phases").is_none());
                assert_eq!(completion.version["phases"].as_array().unwrap().len(), 3);
            })
            .await;
    }
}
