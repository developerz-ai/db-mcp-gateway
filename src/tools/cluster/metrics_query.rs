//! `metrics_query`: Prometheus behind the gateway. With a `namespace` the
//! gateway writes the query from its parts, so it cannot read outside that
//! namespace, nor, with the server's `prometheus_selector`, outside its
//! cluster; free PromQL needs a `cluster_wide` grant and a Prometheus of this
//! cluster alone (`exec::k8s::selector`).

use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::config::ClusterSelector;
use crate::exec::Access;
use crate::exec::k8s::selector::{Aggregate, Matcher, MetricParts, RangeFunction, metric_query};
use crate::exec::k8s::{ClusterError, get_backend_json};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{
    Answer, Call, RESULT_MAX_BYTES, Refused, audited, budget, fit, header, target_of,
};
use super::failure::refused;

const TOOL: &str = crate::mcp::protocol::METRICS_QUERY_TOOL;
const DEFAULT_SERIES: u32 = 100;
const MAX_SERIES: u32 = 1000;
const MAX_SINCE_S: u32 = 7 * 24 * 3600;
const DEFAULT_WINDOW_S: u32 = 300;
const MAX_WINDOW_S: u32 = 24 * 3600;
/// Points per series a range answer may hold.
const MAX_POINTS: u32 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    metric: Option<String>,
    #[serde(default)]
    matchers: Vec<Matcher>,
    #[serde(default)]
    function: Option<RangeFunction>,
    #[serde(default)]
    window_seconds: Option<u32>,
    #[serde(default)]
    aggregate: Option<Aggregate>,
    #[serde(default)]
    by: Vec<String>,
    /// Free PromQL, instead of a namespace and its parts.
    #[serde(default)]
    query: Option<String>,
    /// A range from this many seconds ago; absent → the current value.
    #[serde(default)]
    since_seconds: Option<u32>,
    #[serde(default)]
    step_seconds: Option<u32>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    reason: Option<String>,
}

impl Arguments {
    /// Whether any part of the namespaced form is given.
    fn has_parts(&self) -> bool {
        self.metric.is_some()
            || !self.matchers.is_empty()
            || self.function.is_some()
            || self.window_seconds.is_some()
            || self.aggregate.is_some()
            || !self.by.is_empty()
    }

    /// The confined query, when the call names a namespace; `cluster` is the
    /// server's own label in a shared Prometheus.
    fn build(&self, cluster: Option<&ClusterSelector>) -> Result<Option<String>, &'static str> {
        let Some(namespace) = &self.namespace else {
            return Ok(None);
        };
        let window_s = self.window_seconds.unwrap_or(DEFAULT_WINDOW_S);
        if window_s == 0 || window_s > MAX_WINDOW_S {
            return Err("`window_seconds` must be from 1 to 86400");
        }
        let parts = MetricParts {
            metric: self.metric.as_deref().unwrap_or_default(),
            matchers: &self.matchers,
            function: self.function,
            window_s,
            aggregate: self.aggregate,
            by: &self.by,
            cluster,
        };
        metric_query(namespace, parts).map(Some)
    }
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    // Written down before the grant is judged, so the label is the configured
    // server's, whoever asks.
    let cluster = target_of(ctx, &args.server).and_then(|t| t.prometheus_selector.as_ref());
    let built = args.build(cluster);
    let query = match (&args.query, &built) {
        (Some(query), _) | (None, Ok(Some(query))) => query.clone(),
        _ => String::new(),
    };
    let scope = args.namespace.as_deref().unwrap_or(CLUSTER_WIDE_TARGET);
    let header = header(
        ctx,
        TOOL,
        &args.server,
        scope,
        &query,
        args.reason.as_deref(),
    );
    let (args, query) = (&args, query.as_str());
    audited(ctx, id, header, |call| async move {
        compute(call, args, scope, query, built.err()).await
    })
    .await
}

async fn compute(
    call: Call<'_>,
    args: &Arguments,
    scope: &str,
    query: &str,
    bad_part: Option<&'static str>,
) -> Answer {
    let cluster = call.read(&args.server, scope)?;
    if args.namespace.is_some() && args.query.is_some() {
        return Err(not_confined());
    }
    if args.query.is_some() && cluster.target.prometheus_selector.is_some() {
        return Err(shared_backend());
    }
    if let Some(message) = bad_part {
        return Err(call.invalid(message));
    }
    if args.namespace.is_none() && (args.query.is_none() || args.has_parts()) {
        return Err(call.invalid("pass `namespace` with `metric`, or `query` alone"));
    }
    if args
        .since_seconds
        .is_some_and(|s| s == 0 || s > MAX_SINCE_S)
    {
        return Err(call.invalid("`since_seconds` must be from 1 to 604800"));
    }
    if args.step_seconds == Some(0) {
        return Err(call.invalid("`step_seconds` must be at least 1"));
    }
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_SERIES, grant, MAX_SERIES)? as usize;
    let Some(base) = &cluster.target.prometheus_url else {
        return Err(not_configured("prometheus_url"));
    };
    call.intent(cluster.server, Access::ReadOnly).await?;
    let wait = budget(&cluster.constraints);
    // Prometheus stops the query itself when the gateway stops waiting.
    let timeout = format!("{}ms", wait.as_millis());
    let end = chrono::Utc::now();
    let mut params = vec![
        ("query", query.to_owned()),
        ("timeout", timeout),
        // One more than is shown, to know that there are more.
        ("limit", (limit + 1).to_string()),
    ];
    let path = match args.since_seconds {
        None => "api/v1/query",
        Some(since) => {
            let start = end - chrono::Duration::seconds(i64::from(since));
            let step = step(since, args.step_seconds);
            params.push(("start", start.timestamp().to_string()));
            params.push(("end", end.timestamp().to_string()));
            params.push(("step", step.to_string()));
            "api/v1/query_range"
        }
    };
    let params: Vec<(&str, &str)> = params.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let url = endpoint(base, path);
    let answer = get_backend_json(cluster.target, url, &params, wait, 4 * RESULT_MAX_BYTES)
        .await
        .map_err(|err| call.failed(err))?;
    let (kind, mut series) =
        series_of(answer).ok_or_else(|| call.failed(ClusterError::Malformed))?;
    let truncated = series.len() > limit;
    series.truncate(limit);
    let truncated = fit(&mut series) || truncated;
    let rows = series.len();
    let payload = json!({
        "query": query, "result_type": kind, "series": series, "truncated": truncated,
    });
    Ok(call.ok(&payload, Some(rows), Some(truncated)))
}

/// The step of a range of `since` seconds: both its ends are points.
fn step(since: u32, asked: Option<u32>) -> u32 {
    asked.unwrap_or(60).max(since / MAX_POINTS + 1)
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

/// `path` under `base`, whose own path prefix is kept.
pub(super) fn endpoint(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_path(&format!("{}/{path}", base.path().trim_end_matches('/')));
    url
}

/// Query text next to a namespace: the gateway cannot prove it stays there.
pub(super) fn not_confined() -> Refused {
    refused(
        OutcomeCode::Forbidden,
        "free `query` text cannot be confined to a namespace; it needs a cluster_wide grant and \
         no `namespace`",
        "pass the query's parts instead; the gateway builds it for your namespace",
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

pub(super) fn not_configured(field: &str) -> Refused {
    refused(
        OutcomeCode::UnsupportedBackend,
        &format!("this server has no `{field}` configured"),
        "use k8s_logs, k8s_top or another server",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_holds_at_most_500_points_both_ends_counted() {
        for since in [1, 60, 499, 500, 501, 999, 1000, MAX_SINCE_S] {
            assert!(since / step(since, Some(1)) < MAX_POINTS, "{since}");
        }
        assert_eq!((step(499, Some(1)), step(500, Some(1))), (1, 2));
        assert_eq!(step(3600, None), 60);
    }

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

    #[test]
    fn an_endpoint_keeps_the_base_path() {
        let at = |base: &str| endpoint(&base.parse().unwrap(), "api/v1/query").to_string();
        assert_eq!(at("http://prom:9090"), "http://prom:9090/api/v1/query");
        assert_eq!(at("http://gw/prom/"), "http://gw/prom/api/v1/query");
    }
}
