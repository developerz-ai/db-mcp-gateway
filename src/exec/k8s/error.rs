//! What a cluster call can fail with. No variant carries text the cluster or
//! a driver wrote: an API status message can quote the object it refused, and
//! that object may be a Secret.

use crate::exec::answer_memory::Full;

/// Every variant names the gateway's own reading of the failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClusterError {
    /// The server entry cannot be used (boot checks it; a file can still go
    /// missing afterwards). Names the field.
    #[error("server-side configuration error ({0})")]
    Config(&'static str),
    /// No connection, so nothing was sent.
    #[error("the cluster API is unreachable")]
    Unreachable,
    /// The connection ended after the request went out.
    #[error("the connection to the cluster API was lost before it answered")]
    Interrupted,
    #[error("the cluster API did not answer in time")]
    Timeout,
    /// 401: the gateway's own token was refused.
    #[error("the cluster API refused the gateway's token")]
    Unauthenticated,
    /// 403: the gateway's service account lacks the RBAC verb.
    #[error("the gateway's service account is not allowed to do this in the cluster")]
    Denied,
    #[error("no such object in the cluster")]
    NotFound,
    /// 409, or a precondition that no longer holds.
    #[error("the object changed or already exists")]
    Conflict,
    /// 400 / 422: the API refused the request as written.
    #[error("the cluster API rejected the request as invalid")]
    Invalid,
    /// 410: the list the token continues is no longer kept.
    #[error("the `continue` token expired; list again without it")]
    Expired,
    /// 429.
    #[error("the cluster API is overloaded")]
    Overloaded,
    /// Any other status.
    #[error("the cluster API answered HTTP {0}")]
    Status(u16),
    #[error("the answer is larger than the gateway accepts; narrow the request")]
    TooLarge,
    #[error("the cluster API answered something the gateway cannot read")]
    Malformed,
    /// No memory for what a read brings ([`AnswerMemory`]). Never of a change:
    /// its reply is read whatever there is.
    ///
    /// [`AnswerMemory`]: crate::exec::answer_memory::AnswerMemory
    #[error("the gateway has no memory for the cluster's answer")]
    NoMemory(Full),
}

impl ClusterError {
    pub(super) fn from_status(status: u16) -> Self {
        match status {
            400 | 422 => Self::Invalid,
            401 => Self::Unauthenticated,
            403 => Self::Denied,
            404 => Self::NotFound,
            409 => Self::Conflict,
            410 => Self::Expired,
            429 => Self::Overloaded,
            504 => Self::Timeout,
            other => Self::Status(other),
        }
    }

    /// A transport failure. The `reqwest` error itself is dropped: it can
    /// quote the URL.
    pub(super) fn from_transport(err: &reqwest::Error) -> Self {
        if err.is_builder() {
            // Never sent. Of what goes into a request only the token's file
            // is not checked before: a line break in it makes no header.
            Self::Config("token_file")
        } else if err.is_connect() {
            Self::Unreachable
        } else if err.is_timeout() {
            Self::Timeout
        } else {
            Self::Interrupted
        }
    }

    /// Whether a change the failed request asked for may have happened: only
    /// an answer that refuses it, or a request never sent, rules it out.
    pub fn may_have_applied(self) -> bool {
        match self {
            Self::Interrupted | Self::Timeout | Self::TooLarge | Self::Malformed => true,
            Self::Status(status) => !(400..500).contains(&status),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refusal_or_an_unsent_request_rules_the_change_out() {
        for status in [400, 401, 403, 404, 409, 422, 429, 410] {
            assert!(
                !ClusterError::from_status(status).may_have_applied(),
                "{status}"
            );
        }
        for status in [500, 502, 503, 504] {
            assert!(
                ClusterError::from_status(status).may_have_applied(),
                "{status}"
            );
        }
        assert!(!ClusterError::Unreachable.may_have_applied());
        assert!(ClusterError::Interrupted.may_have_applied());
    }

    /// A change that never left must not answer "it may have been made".
    #[tokio::test]
    async fn a_token_that_makes_no_header_is_a_request_never_sent() {
        let request = reqwest::Client::new().post("http://127.0.0.1:9/");
        let err = request.bearer_auth("two\nlines").send().await.unwrap_err();
        let err = ClusterError::from_transport(&err);
        assert_eq!(err, ClusterError::Config("token_file"));
        assert!(!err.may_have_applied());
    }
}
