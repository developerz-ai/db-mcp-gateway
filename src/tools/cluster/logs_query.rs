//! `logs_query`: Loki behind the gateway. With a `namespace` the gateway
//! writes the query from its parts, so it cannot read outside that namespace;
//! free LogQL needs a `cluster_wide` grant (`exec::k8s::selector`).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::get_backend_json;
use crate::exec::k8s::selector::{Matcher, log_query};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{Answer, Call, RESULT_MAX_BYTES, audited, budget, fit, header};
use super::metrics_query::{endpoint, not_configured, not_confined};

const TOOL: &str = crate::mcp::protocol::LOGS_QUERY_TOOL;
const DEFAULT_LINES: u32 = 100;
const MAX_LINES: u32 = 5000;
const DEFAULT_SINCE_S: u32 = 3600;
const MAX_SINCE_S: u32 = 24 * 3600;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    matchers: Vec<Matcher>,
    /// Keep lines holding every one of these texts.
    #[serde(default)]
    contains: Vec<String>,
    /// Drop lines holding any of these.
    #[serde(default)]
    excludes: Vec<String>,
    /// Free LogQL, instead of a namespace and its parts.
    #[serde(default)]
    query: Option<String>,
    /// The range starts this many seconds ago.
    #[serde(default)]
    since_seconds: Option<u32>,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    reason: Option<String>,
}

impl Arguments {
    fn has_parts(&self) -> bool {
        !(self.matchers.is_empty() && self.contains.is_empty() && self.excludes.is_empty())
    }
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let built = args.namespace.as_deref().map_or(Ok(None), |namespace| {
        log_query(namespace, &args.matchers, &args.contains, &args.excludes).map(Some)
    });
    let query = match (&built, &args.query) {
        (_, Some(query)) | (Ok(Some(query)), None) => query.clone(),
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
    if let Some(message) = bad_part {
        return Err(call.invalid(message));
    }
    if args.namespace.is_none() && (args.query.is_none() || args.has_parts()) {
        return Err(call.invalid("pass `namespace` with its parts, or `query` alone"));
    }
    let since = args.since_seconds.unwrap_or(DEFAULT_SINCE_S);
    if since == 0 || since > MAX_SINCE_S {
        return Err(call.invalid("`since_seconds` must be from 1 to 86400"));
    }
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_LINES, grant, MAX_LINES)?;
    let Some(base) = &cluster.target.loki_url else {
        return Err(not_configured("loki_url"));
    };
    call.intent(cluster.server, Access::ReadOnly).await?;
    let end = chrono::Utc::now();
    let start = end - chrono::Duration::seconds(i64::from(since));
    let (start, end, lines) = (start.to_rfc3339(), end.to_rfc3339(), limit.to_string());
    let params = [
        ("query", query),
        ("start", &start),
        ("end", &end),
        ("limit", &lines),
        ("direction", "backward"),
    ];
    let url = endpoint(base, "loki/api/v1/query_range");
    let wait = budget(&cluster.constraints);
    let answer = get_backend_json(cluster.target, url, &params, wait, 4 * RESULT_MAX_BYTES)
        .await
        .map_err(|err| call.failed(err))?;
    let data = &answer["data"];
    let mut rows = match data["resultType"].as_str() {
        Some("streams") => lines_of(&data["result"]),
        // A metric query (free LogQL only): its series as they are.
        Some(_) => data["result"].as_array().cloned().unwrap_or_default(),
        None => {
            return Err(super::failure::refused(
                OutcomeCode::Internal,
                "the log backend answered something the gateway cannot read",
                "report the request_id to the operator",
            ));
        }
    };
    let truncated = rows.len() >= limit as usize;
    rows.truncate(limit as usize);
    let truncated = fit(&mut rows) || truncated;
    let count = rows.len();
    let payload = json!({ "query": query, "lines": rows, "truncated": truncated });
    Ok(call.ok(&payload, Some(count), Some(truncated)))
}

/// Every stream's lines in one list, newest first.
fn lines_of(streams: &Value) -> Vec<Value> {
    let mut lines: Vec<(u128, Value)> = Vec::new();
    for stream in streams.as_array().into_iter().flatten() {
        for entry in stream["values"].as_array().into_iter().flatten() {
            let at = entry[0]
                .as_str()
                .and_then(|ns| ns.parse().ok())
                .unwrap_or(0);
            let line = json!({ "ts_ns": entry[0], "labels": stream["stream"], "line": entry[1] });
            lines.push((at, line));
        }
    }
    lines.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    lines.into_iter().map(|(_, line)| line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines_of_all_streams_are_merged_newest_first() {
        let streams = json!([
            { "stream": { "pod": "a" }, "values": [["30", "c"], ["10", "a"]] },
            { "stream": { "pod": "b" }, "values": [["20", "b"]] },
        ]);
        let lines = lines_of(&streams);
        let text: Vec<_> = lines.iter().map(|l| l["line"].as_str().unwrap()).collect();
        assert_eq!(text, ["c", "b", "a"]);
        assert_eq!(lines[1]["labels"]["pod"], "b");
        assert!(lines_of(&Value::Null).is_empty());
    }
}
