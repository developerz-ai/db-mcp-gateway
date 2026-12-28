//! What `logs_query` and `metrics_query` share: a query in one of two modes
//! (a namespace and its parts, or free text), the refusals of each, and
//! reading what Loki and Prometheus answer in the same shape.

use serde_json::Value;

use crate::exec::k8s::{Backend, BackendError, ClusterError};
use crate::mcp::protocol::{LOGS_QUERY_TOOL, METRICS_QUERY_TOOL};
use crate::tools::audit_dispatch::{OutcomeCode, elapsed_ms_since};
use crate::tools::capabilities::capabilities;

use super::call::{Call, RESULT_MAX_BYTES, Refused, budget};
use super::failure::{HINT_OPERATOR, HINT_TRANSIENT, refused};
use super::grant::{Cluster, listed};

/// Most bytes of one answer read; [`RESULT_MAX_BYTES`] of it are shown.
pub(super) const ANSWER_MAX_BYTES: usize = 4 * RESULT_MAX_BYTES;

/// One of the two backends, as its tool speaks of it.
#[derive(Debug)]
pub(super) struct Kind {
    name: &'static str,
    /// The config key of its URL, and that of its tenant.
    field: &'static str,
    tenant: &'static str,
    tool: &'static str,
    /// Next steps: without the backend, and after an answer that never came
    /// or was too large. The second holds for free `query` text as for its
    /// parts, so it names no argument that only one of the two takes.
    without: &'static str,
    narrow: &'static str,
}

pub(super) const LOKI: Kind = Kind {
    name: "Loki",
    field: "loki_url",
    tenant: "loki_tenant",
    tool: LOGS_QUERY_TOOL,
    without: "read one pod's log with k8s_logs on this server",
    narrow: "shorten `since_seconds` (3600 when left out), or read fewer streams: match more \
             labels, e.g. pod or app",
};
pub(super) const PROMETHEUS: Kind = Kind {
    name: "Prometheus",
    field: "prometheus_url",
    tenant: "prometheus_tenant",
    tool: METRICS_QUERY_TOOL,
    without: "current CPU and memory on this server are in k8s_top",
    narrow: "read fewer series: match more labels, or aggregate; a range also gets smaller with a \
             shorter `since_seconds` or a larger `step_seconds`",
};

impl Call<'_> {
    pub async fn open_backend(
        &self,
        kind: &Kind,
        cluster: &Cluster<'_>,
        base: &url::Url,
        tenant: Option<&str>,
    ) -> Result<Backend, Refused> {
        Backend::open(cluster.target, base, tenant, budget(&cluster.constraints))
            .await
            .map_err(|err| self.query_failed(kind, err.into()))
    }

    /// The server has no such backend. Says which of the caller's servers do,
    /// as `list_servers` shows them.
    pub fn not_configured(&self, kind: &Kind) -> Refused {
        let mut message = format!("this server has no `{}` configured", kind.field);
        let held = capabilities(self.ctx.identity, self.ctx.config);
        let elsewhere = held.iter().filter(|held| held.tools.contains(&kind.tool));
        if let Some(servers) = listed(elsewhere.map(|held| &held.server)) {
            message.push_str(&format!("; {} works on: {servers}", kind.tool));
        }
        refused(OutcomeCode::UnsupportedBackend, &message, kind.without)
    }

    /// A query the backend refused or did not answer.
    pub fn query_failed(&self, kind: &Kind, err: BackendError) -> Refused {
        let name = kind.name;
        let err = match err {
            BackendError::Query(fault) => {
                return self.invalid(&format!("{name} refused the query: {fault}"));
            }
            BackendError::Failed(err) => err,
        };
        let (code, message, hint) = match err {
            ClusterError::Config(_) | ClusterError::NoMemory(_) => return self.failed(err),
            ClusterError::TooLarge => {
                return self.invalid(&format!(
                    "the answer is larger than the gateway reads; {}",
                    kind.narrow
                ));
            }
            ClusterError::Timeout => (
                OutcomeCode::Timeout,
                format!("{name} did not answer in time"),
                kind.narrow,
            ),
            ClusterError::Denied => (
                OutcomeCode::PermissionDenied,
                format!("{name} refuses the gateway"),
                HINT_OPERATOR,
            ),
            // No redirect is followed, so one is met again by every call.
            ClusterError::NotFound | ClusterError::Status(300..=399) => (
                OutcomeCode::NotFound,
                format!("nothing answers queries at the configured `{}`", kind.field),
                HINT_OPERATOR,
            ),
            ClusterError::Malformed => (
                OutcomeCode::Internal,
                format!("{name} answered something the gateway cannot read"),
                HINT_OPERATOR,
            ),
            ClusterError::Unauthenticated => (
                OutcomeCode::PermissionDenied,
                format!(
                    "{name} asks for credentials, which the gateway never sends it, or for a \
                     tenant, which the operator sets as `{}`",
                    kind.tenant
                ),
                HINT_OPERATOR,
            ),
            _ => (
                OutcomeCode::Unavailable,
                format!("{name} is unreachable or overloaded"),
                HINT_TRANSIENT,
            ),
        };
        let mut outcome = refused(code, &message, hint);
        outcome.elapsed_ms = Some(elapsed_ms_since(self.started));
        outcome
    }
}

/// Query text next to a namespace: the gateway cannot prove it stays there.
pub(super) fn not_confined() -> Refused {
    refused(
        OutcomeCode::Forbidden,
        "free `query` text cannot be confined to a namespace; it needs a cluster_wide grant and \
         no `namespace`",
        "drop `query` and pass its parts next to `namespace`; the gateway writes the query",
    )
}

/// Free query text on a server whose backend other clusters share: nothing
/// could hold it to this cluster's label.
pub(super) fn shared_backend() -> Refused {
    refused(
        OutcomeCode::Forbidden,
        "this server's backend holds other clusters' data too, and free `query` text cannot be \
         held to this one",
        "pass `namespace` and its parts; the gateway adds this cluster's label",
    )
}

/// The type and the result both backends answer with. `None` for any other
/// JSON: an endpoint that is not one of theirs must not read as "no match".
pub(super) fn result_of(mut answer: Value) -> Option<(String, Vec<Value>)> {
    let data = answer.get_mut("data")?;
    let kind = data.get("resultType")?.as_str()?.to_owned();
    match data.get_mut("result")?.take() {
        Value::Array(result) => Some((kind, result)),
        _ => None,
    }
}

/// [`result_of`] a metric query, as a list of series.
pub(super) fn series_of(answer: Value) -> Option<(String, Vec<Value>)> {
    let (kind, result) = result_of(answer)?;
    let series = match kind.as_str() {
        "vector" | "matrix" if result.iter().all(|s| s["metric"].is_object()) => result,
        // One value, not a list.
        "scalar" | "string" => vec![Value::Array(result)],
        _ => return None,
    };
    Some((kind, series))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn only_an_answer_of_the_backend_counts_as_one() {
        let answer =
            |kind: &str, result: Value| json!({ "data": { "resultType": kind, "result": result } });
        for bad in [
            json!({}),
            json!([]),
            json!("ok"),
            json!({ "data": [] }),
            json!({ "data": { "result": [] } }),
            answer("vector", Value::Null),
            answer("vector", json!([{ "value": [1, "2"] }])),
            answer("streams", json!([])),
        ] {
            assert!(series_of(bad.clone()).is_none(), "{bad}");
        }
        assert!(series_of(answer("matrix", json!([]))).unwrap().1.is_empty());
        let scalar = series_of(answer("scalar", json!([1, "2"]))).unwrap().1;
        assert_eq!(scalar, [json!([1, "2"])]);
    }
}
