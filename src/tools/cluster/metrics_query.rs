//! `metrics_query`: Prometheus behind the gateway. With a `namespace` the
//! gateway writes the query from its parts, so it cannot read outside that
//! namespace, nor, with the server's `prometheus_selector`, outside its
//! cluster; free PromQL needs a `cluster_wide` grant and a Prometheus of this
//! cluster alone (`exec::k8s::selector`).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::config::ClusterSelector;
use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::exec::k8s::selector::{Aggregate, Matcher, MetricParts, RangeFunction, metric_query};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::args;
use super::backend::{ANSWER_MAX_BYTES, PROMETHEUS, not_confined, series_of, shared_backend};
use super::call::{Answer, Call, audited, budget, fit, header, target_of};
use super::grant::{EVERY_NAMESPACE, FREE_QUERY};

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
    #[serde(default, deserialize_with = "args::namespace")]
    namespace: Option<String>,
    #[serde(default)]
    metric: Option<String>,
    #[serde(default, deserialize_with = "args::matchers")]
    matchers: Vec<Matcher>,
    #[serde(default)]
    function: Option<RangeFunction>,
    #[serde(default, deserialize_with = "args::seconds")]
    window_seconds: Option<u32>,
    #[serde(default)]
    aggregate: Option<Aggregate>,
    #[serde(default, deserialize_with = "args::texts")]
    by: Vec<String>,
    /// Free PromQL, instead of a namespace and its parts.
    #[serde(default)]
    query: Option<String>,
    /// A range from this many seconds ago; absent → the current value.
    #[serde(default, deserialize_with = "args::seconds")]
    since_seconds: Option<u32>,
    #[serde(default, deserialize_with = "args::seconds")]
    step_seconds: Option<u32>,
    #[serde(default, deserialize_with = "args::count")]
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
    fn build(&self, cluster: Option<&ClusterSelector>) -> Result<Option<String>, String> {
        let Some(namespace) = &self.namespace else {
            return Ok(None);
        };
        let Some(metric) = &self.metric else {
            return Err(
                "`metric` is missing: pass one metric name next to `namespace`, e.g. \
                 \"container_memory_working_set_bytes\""
                    .into(),
            );
        };
        if self.window_seconds.is_some() && self.function.is_none() {
            return Err(
                "`window_seconds` needs a `function` that looks back over it, e.g. \"function\": \
                 \"rate\""
                    .into(),
            );
        }
        let window_s = self.window_seconds.unwrap_or(DEFAULT_WINDOW_S);
        if window_s == 0 || window_s > MAX_WINDOW_S {
            return Err("`window_seconds` must be from 1 to 86400, e.g. 300".into());
        }
        let parts = MetricParts {
            metric,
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
    let mut args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    if args.namespace.is_none() && args.query.is_none() {
        args.namespace = args::matched_namespace(&args.matchers);
    }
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
        compute(call, args, query, built.err()).await
    })
    .await
}

async fn compute(
    call: Call<'_>,
    args: &Arguments,
    query: &str,
    bad_part: Option<String>,
) -> Answer {
    let namespace = args.namespace.as_deref();
    // A `namespace` beside a free query does not hold it there.
    let (scope, whole) = match args.query {
        Some(_) => (None, &FREE_QUERY),
        None => (namespace, &EVERY_NAMESPACE),
    };
    let cluster = call.read(&args.server, scope, whole)?;
    let Some(base) = &cluster.target.prometheus_url else {
        return Err(call.not_configured(&PROMETHEUS));
    };
    if namespace.is_some() && args.query.is_some() {
        return Err(not_confined());
    }
    if args.query.is_some() && cluster.target.prometheus_selector.is_some() {
        return Err(shared_backend());
    }
    call.check_namespace(namespace)?;
    if let Some(message) = bad_part {
        return Err(call.invalid(&message));
    }
    if namespace.is_none() && (args.query.is_none() || args.has_parts()) {
        return Err(call.invalid(
            "pass `namespace` with `metric`, e.g. \"namespace\": \"web\", \"metric\": \"up\"; or \
             PromQL in `query` and none of the parts",
        ));
    }
    if args
        .since_seconds
        .is_some_and(|s| s == 0 || s > MAX_SINCE_S)
    {
        return Err(call.invalid(
            "`since_seconds` must be from 1 to 604800, 7 days back from now, e.g. 3600; leave it \
             out for the current value",
        ));
    }
    if args.step_seconds.is_some() && args.since_seconds.is_none() {
        return Err(call.invalid(
            "`step_seconds` needs a range to step through: pass `since_seconds`, e.g. 3600",
        ));
    }
    if args.step_seconds == Some(0) {
        return Err(call.invalid("`step_seconds` must be at least 1, e.g. 60"));
    }
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_SERIES, grant, MAX_SERIES)? as usize;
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
    let tenant = cluster.target.prometheus_tenant.as_deref();
    let backend = call
        .open_backend(&PROMETHEUS, &cluster, base, tenant)
        .await?;
    let answer = backend
        .get(path, &params, ANSWER_MAX_BYTES)
        .await
        .map_err(|err| call.query_failed(&PROMETHEUS, err))?;
    let malformed = || call.query_failed(&PROMETHEUS, ClusterError::Malformed.into());
    let (kind, mut series) = series_of(answer).ok_or_else(malformed)?;
    let truncated = series.len() > limit;
    series.truncate(limit);
    let truncated = fit(&mut series) || truncated;
    let rows = series.len();
    // A label value is any text a workload cares to export; a number is not.
    let labels = |s: &Value| {
        s["metric"]
            .as_object()
            .is_some_and(|labels| !labels.is_empty())
    };
    let labelled = series.iter().any(labels);
    let payload = json!({
        "query": query, "result_type": kind, "series": series, "truncated": truncated,
    });
    Ok(if labelled {
        call.content(payload, rows, truncated)
    } else {
        call.ok(&payload, Some(rows), Some(truncated))
    })
}

/// The step of a range of `since` seconds: both its ends are points.
fn step(since: u32, asked: Option<u32>) -> u32 {
    asked.unwrap_or(60).max(since / MAX_POINTS + 1)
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
}
