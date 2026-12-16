//! What a failed or refused cluster call answers: its outcome code, its next
//! step, and, for a change, whether it may have happened.

use crate::audit::intent::WRITE_MAY_HAVE_COMMITTED;
use crate::exec::k8s::ClusterError;
use crate::tools::audit_dispatch::{
    OutcomeCode, Reply, WriteEffect, WriteState, elapsed_ms_since, error_outcome,
};

use super::call::{Call, Refused};

const HINT_NOT_FOUND: &str = "check the name with k8s_get on the same namespace";
const HINT_CONFLICT: &str = "read the object again, then decide whether the change is still wanted";
const HINT_DENIED: &str = "the gateway's service account lacks this RBAC verb; tell the operator";
const HINT_TIMEOUT: &str = "narrow the request: one object, a selector, a shorter range";
const HINT_OPERATOR: &str = "a gateway or cluster fault: report the request_id to the operator";
const HINT_TRANSIENT: &str = "transient: call again after a short backoff";
const HINT_UNSAFE: &str = "the gateway never does this; make the change through its own review";
const HINT_NO_GRANT: &str =
    "see `capabilities` in list_servers for the clusters, namespaces and tools you can use";

/// The one answer for an unknown server, a server that is no cluster and a
/// namespace the caller holds nothing on.
pub(super) fn no_grant() -> Refused {
    refused(
        OutcomeCode::Forbidden,
        "no grant for this action on this server and namespace",
        HINT_NO_GRANT,
    )
}

pub(super) fn refused(code: OutcomeCode, message: &str, hint: &'static str) -> Refused {
    let mut outcome = error_outcome(code, message);
    outcome.reply = Reply::Hinted(hint);
    Box::new(outcome)
}

pub(super) fn with_state(outcome: &mut crate::tools::audit_dispatch::Outcome, state: WriteState) {
    outcome.write = Some(WriteEffect {
        rows_affected: None,
        state,
    });
}

impl Call<'_> {
    /// A failed read.
    pub fn failed(&self, err: ClusterError) -> Refused {
        let (code, hint) = match err {
            ClusterError::Invalid | ClusterError::TooLarge | ClusterError::Expired => {
                return self.invalid(&err.to_string());
            }
            ClusterError::Config(field) => {
                tracing::error!(field, server = self.header.server, "cluster entry unusable");
                return Box::new(error_outcome(
                    OutcomeCode::Internal,
                    "server-side configuration error",
                ));
            }
            ClusterError::NotFound => (OutcomeCode::NotFound, HINT_NOT_FOUND),
            ClusterError::Conflict => (OutcomeCode::Conflict, HINT_CONFLICT),
            ClusterError::Denied => (OutcomeCode::PermissionDenied, HINT_DENIED),
            ClusterError::Timeout => (OutcomeCode::Timeout, HINT_TIMEOUT),
            ClusterError::Malformed => (OutcomeCode::Internal, HINT_OPERATOR),
            ClusterError::Unauthenticated => (OutcomeCode::Unavailable, HINT_OPERATOR),
            ClusterError::Unreachable
            | ClusterError::Interrupted
            | ClusterError::Overloaded
            | ClusterError::Status(_) => (OutcomeCode::Unavailable, HINT_TRANSIENT),
        };
        let mut outcome = refused(code, &err.to_string(), hint);
        outcome.elapsed_ms = Some(elapsed_ms_since(self.started));
        outcome
    }

    /// A failed change that may nevertheless have happened. Where it may, the
    /// answer says to check before sending it again, whatever hint is set here.
    pub fn failed_write(&self, err: ClusterError) -> Refused {
        let state = if err.may_have_applied() {
            WriteState::Unknown
        } else {
            WriteState::NotApplied
        };
        // The answer was too large, not the request: nothing to narrow.
        let mut outcome = self.failed(match err {
            ClusterError::TooLarge => ClusterError::Malformed,
            err => err,
        });
        if let (WriteState::Unknown, Some(message)) = (state, &mut outcome.error_message) {
            message.push_str(&format!(" ({WRITE_MAY_HAVE_COMMITTED})"));
        }
        with_state(&mut outcome, state);
        outcome
    }

    /// A change refused before anything that could apply it was sent.
    pub fn unsent(&self, err: ClusterError) -> Refused {
        let mut outcome = self.failed(err);
        with_state(&mut outcome, WriteState::NotApplied);
        outcome
    }

    /// The call is allowed, its effect is one the gateway never causes.
    pub fn unsafe_operation(&self, why: &str) -> Refused {
        let mut outcome = refused(OutcomeCode::UnsafeOperation, why, HINT_UNSAFE);
        with_state(&mut outcome, WriteState::NotApplied);
        outcome
    }
}
