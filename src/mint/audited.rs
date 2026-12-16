//! One release nobody called for in a request, audited as a tool call is:
//! the intent commits first, or the issuer is not asked; the completion
//! commits before the row is settled. The subject is the gateway itself, under
//! a prefix no login and no service account can carry; the run and the account
//! the credential was for are named beside it.

use std::time::Instant;

use uuid::Uuid;

use crate::audit::{self, AuditRow, CallIntent, OutcomeCode};
use crate::auth::session::SYSTEM_SUBJECT_PREFIX;
use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::state::mints::{self, Mint};

use super::release::{Ended, ReleaseError, release};
use super::sweep::Sweep;

/// `audit_calls.tool` of a swept release.
pub const SWEEP_TOOL: &str = "mint_sweep";
const DB_TYPE: &str = "kubernetes";
const EMAIL: &str = "mint-sweep@system.invalid";

/// The release failed, and was logged.
#[derive(Debug)]
pub(super) enum Failed {
    /// The audit row or the settled credential could not be written.
    StateDb,
    Cluster {
        down: bool,
    },
}

pub(super) async fn release_audited(sweep: Sweep<'_>, mint: &Mint) -> Result<(), Failed> {
    let subject = format!("{SYSTEM_SUBJECT_PREFIX}mint-sweep");
    let what = format!(
        "end kube_token subject={} scope={} handle={} minted_by={} request_id={}",
        mint.service_account, mint.namespace, mint.handle, mint.user_sub, mint.request_id
    );
    let request_id = Uuid::new_v4();
    let intent = CallIntent {
        request_id,
        user_sub: &subject,
        user_email: EMAIL,
        tool: SWEEP_TOOL,
        server: &mint.server_name,
        database: &mint.namespace,
        db_type: Some(DB_TYPE),
        access: Access::ReadWrite,
        sql: Some(&what),
        reason: None,
        upstream_actor: None,
        upstream_run_id: Some(&mint.run_id),
    };
    let unaudited = |err: audit::AuditError, phase: &str| {
        tracing::error!(class = %err.class(), phase, "mint sweep audit write failed");
        Failed::StateDb
    };
    audit::intent::record(sweep.pool, &intent)
        .await
        .map_err(|err| unaudited(err, "intent"))?;

    let started = Instant::now();
    let result = release(sweep.config, mint).await;
    let row = AuditRow {
        id: Uuid::new_v4(),
        request_id: request_id.to_string(),
        user_sub: subject.clone(),
        user_email: EMAIL.to_owned(),
        groups: Vec::new(),
        tool: SWEEP_TOOL.to_owned(),
        server: Some(mint.server_name.clone()),
        database: Some(mint.namespace.clone()),
        sql: Some(what.clone()),
        reason: None,
        outcome: result
            .as_ref()
            .map_or_else(outcome_of, |_| OutcomeCode::Success),
        elapsed_ms: i64::try_from(started.elapsed().as_millis()).ok(),
        row_count: None,
        truncated: None,
        error_message: match &result {
            Ok(Ended::Deleted) => None,
            Ok(Ended::Expired(why)) => Some(format!("expired at the issuer; {why}")),
            Err(err) => Some(err.to_string()),
        },
        agent_client: None,
        ip: None,
        db_type: Some(DB_TYPE.to_owned()),
        upstream_actor: None,
        upstream_run_id: Some(mint.run_id.clone()),
        rows_affected: None,
        sql_truncated: false,
        params: None,
    };
    // Unrecorded, the release does not count: it is done, and audited, again.
    audit::log(sweep.pool, &row)
        .await
        .map_err(|err| unaudited(err, "completion"))?;
    sweep.sinks.send(&row, sweep.tasks);

    if let Err(err) = result {
        // The handle is a name, not a credential; without it an operator
        // could not finish by hand.
        tracing::error!(
            %err,
            server = %mint.server_name,
            scope = %mint.namespace,
            handle = %mint.handle,
            failures = mint.failures,
            "minted credential could not be ended; will retry"
        );
        return Err(Failed::Cluster {
            down: err.is_target_down(),
        });
    }
    mints::mark_released(sweep.pool, mint.id)
        .await
        .map(|_| ())
        .map_err(|err| {
            tracing::error!(
                class = %crate::state::connect_error_class(&err),
                "ended credential not settled; will retry"
            );
            Failed::StateDb
        })
}

fn outcome_of(err: &ReleaseError) -> OutcomeCode {
    match err {
        ReleaseError::NotConfigured => OutcomeCode::NotFound,
        ReleaseError::OtherTarget => OutcomeCode::Conflict,
        ReleaseError::Cluster(ClusterError::Timeout) => OutcomeCode::Timeout,
        ReleaseError::Cluster(ClusterError::Denied) => OutcomeCode::PermissionDenied,
        ReleaseError::Cluster(ClusterError::Config(_) | ClusterError::Malformed) => {
            OutcomeCode::Internal
        }
        ReleaseError::Cluster(_) => OutcomeCode::Unavailable,
    }
}
