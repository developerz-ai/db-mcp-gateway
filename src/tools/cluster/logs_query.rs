//! `logs_query`: Loki behind the gateway. With a `namespace` the gateway
//! writes the query from its parts, so it cannot read outside that namespace,
//! nor, with the server's `loki_selector`, outside its cluster; free LogQL
//! needs a `cluster_wide` grant and a Loki of this cluster alone
//! (`exec::k8s::selector`).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::selector::{Matcher, log_query};
use crate::exec::k8s::{Backend, BackendError, ClusterError};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::args;
use super::backend::{ANSWER_MAX_BYTES, LOKI, not_confined, result_of, series_of, shared_backend};
use super::call::{Answer, Call, RESULT_MAX_BYTES, audited, fit, header, target_of};
use super::grant::{EVERY_NAMESPACE, FREE_QUERY};

const TOOL: &str = crate::mcp::protocol::LOGS_QUERY_TOOL;
const DEFAULT_LINES: u32 = 100;
const MAX_LINES: u32 = 5000;
const DEFAULT_SINCE_S: u32 = 3600;
const MAX_SINCE_S: u32 = 24 * 3600;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default, deserialize_with = "args::namespace")]
    namespace: Option<String>,
    #[serde(default, deserialize_with = "args::matchers")]
    matchers: Vec<Matcher>,
    /// Keep lines holding every one of these texts.
    #[serde(default, deserialize_with = "args::filters")]
    contains: Vec<String>,
    /// Drop lines holding any of these.
    #[serde(default, deserialize_with = "args::filters")]
    excludes: Vec<String>,
    /// Free LogQL, instead of a namespace and its parts.
    #[serde(default)]
    query: Option<String>,
    /// The range starts this many seconds ago.
    #[serde(default, deserialize_with = "args::seconds")]
    since_seconds: Option<u32>,
    #[serde(default, deserialize_with = "args::count")]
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
    // The query is written down before the grant is judged, so the label is
    // the configured server's, whoever asks.
    let cluster = target_of(ctx, &args.server).and_then(|t| t.loki_selector.as_ref());
    let built = args.namespace.as_deref().map_or(Ok(None), |namespace| {
        let parts = (&args.matchers, &args.contains, &args.excludes);
        log_query(namespace, cluster, parts.0, parts.1, parts.2).map(Some)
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
    let Some(base) = &cluster.target.loki_url else {
        return Err(call.not_configured(&LOKI));
    };
    if namespace.is_some() && args.query.is_some() {
        return Err(not_confined());
    }
    if args.query.is_some() && cluster.target.loki_selector.is_some() {
        return Err(shared_backend());
    }
    call.check_namespace(namespace)?;
    if let Some(message) = bad_part {
        return Err(call.invalid(&message));
    }
    if namespace.is_none() && (args.query.is_none() || args.has_parts()) {
        return Err(call.invalid(
            "pass `namespace` with `matchers`, `contains` and `excludes`, e.g. \"namespace\": \
             \"web\", \"contains\": [\"error\"]; or LogQL in `query` and none of those",
        ));
    }
    let since = args.since_seconds.unwrap_or(DEFAULT_SINCE_S);
    if since == 0 || since > MAX_SINCE_S {
        return Err(call.invalid(
            "`since_seconds` must be from 1 to 86400, 24 h back from now, e.g. 3600; no older log \
             can be read",
        ));
    }
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_LINES, grant, MAX_LINES)?;
    call.intent(cluster.server, Access::ReadOnly).await?;
    let backend = call.open_backend(&LOKI, &cluster, base).await?;
    let (answer, limit) = newest(&backend, query, since, limit)
        .await
        .map_err(|err| call.query_failed(&LOKI, err))?;
    let read = if answer["data"]["resultType"] == "streams" {
        result_of(answer).and_then(|(_, streams)| newest_lines(&streams, limit))
    } else {
        // A metric query (free LogQL only): its series as they are.
        series_of(answer).map(|(_, mut series)| {
            let more = series.len() > limit;
            series.truncate(limit);
            (series, more)
        })
    };
    let malformed = || call.query_failed(&LOKI, ClusterError::Malformed.into());
    let (mut rows, more) = read.ok_or_else(malformed)?;
    let truncated = fit(&mut rows) || more;
    let count = rows.len();
    let payload = json!({ "query": query, "lines": rows, "truncated": truncated });
    Ok(call.content(payload, count, truncated))
}

/// Loki's answer to `query` over the last `since` seconds, and the number of
/// lines it was asked for: `limit`, or fewer where that many are more bytes
/// than are read. A line is shown with its labels, so a quarter of an answer
/// four times too large is about what the result holds anyway.
async fn newest(
    backend: &Backend,
    query: &str,
    since: u32,
    limit: u32,
) -> Result<(Value, usize), BackendError> {
    let end = chrono::Utc::now();
    let start = end - chrono::Duration::seconds(i64::from(since));
    let (start, end) = (start.to_rfc3339(), end.to_rfc3339());
    let of_lines = asks_for_lines(query);
    let mut lines = limit;
    loop {
        let asked = lines.to_string();
        let params = [
            ("query", query),
            ("start", &start),
            ("end", &end),
            ("limit", &asked),
            ("direction", "backward"),
        ];
        let answer = backend
            .get("loki/api/v1/query_range", &params, ANSWER_MAX_BYTES)
            .await;
        match answer {
            Err(BackendError::Failed(ClusterError::TooLarge)) if lines > 1 && of_lines => {
                lines = (lines / 4).max(1);
            }
            answer => return Ok((answer?, lines as usize)),
        }
    }
}

/// The newest `limit` lines of all streams together, as many as the result
/// cap may hold, and whether there may be more. `None` for streams that are
/// not what Loki sends.
fn newest_lines(streams: &[Value], limit: usize) -> Option<(Vec<Value>, bool)> {
    let mut entries = Vec::new();
    for stream in streams {
        let labels = &stream["stream"];
        let labels_size = labels.is_object().then(|| labels.to_string().len())?;
        for entry in stream["values"].as_array()? {
            let (at, line) = (entry[0].as_str()?, entry[1].as_str()?);
            entries.push((at.parse::<u64>().ok()?, line, labels, labels_size));
        }
    }
    entries.sort_by_key(|(at, ..)| std::cmp::Reverse(*at));
    let (mut lines, mut size) = (Vec::new(), 0);
    for (at, line, labels, labels_size) in entries.iter().take(limit) {
        // Every line repeats its stream's labels, so a small answer can grow
        // far past the cap: weigh a line before copying them.
        size += labels_size + line.len();
        if size > RESULT_MAX_BYTES {
            return Some((lines, true));
        }
        lines.push(json!({ "ts_ns": at.to_string(), "labels": labels, "line": line }));
    }
    Some((lines, entries.len() >= limit))
}

/// Whether a LogQL query starts with its selector, comments and parentheses
/// aside. A metric query does not, and has no lines to limit: asked again it
/// would be as large.
fn asks_for_lines(query: &str) -> bool {
    let mut lines = query
        .lines()
        .map(|line| line.trim_start_matches(|c: char| c == '(' || c.is_whitespace()));
    let first = lines.find(|line| !line.is_empty() && !line.starts_with('#'));
    first.is_some_and(|line| line.starts_with('{'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_query_for_lines_is_asked_for_fewer() {
        for lines in ["{a=\"b\"} |= `x`", "# a\n #b\r\n ((\n {a=\"b\"} ))"] {
            assert!(asks_for_lines(lines), "{lines}");
        }
        for metric in [
            "(rate({a=\"b\"}[1m]))",
            "# {\nrate({a=\"b\"}[1m])",
            "# {",
            "",
        ] {
            assert!(!asks_for_lines(metric), "{metric}");
        }
    }

    #[test]
    fn lines_of_all_streams_are_merged_newest_first() {
        let streams = [
            json!({ "stream": { "pod": "a" }, "values": [["30", "c"], ["10", "a"]] }),
            json!({ "stream": { "pod": "b" }, "values": [["20", "b"]] }),
        ];
        let (lines, more) = newest_lines(&streams, 9).unwrap();
        let text: Vec<_> = lines.iter().map(|l| l["line"].as_str().unwrap()).collect();
        assert_eq!((text, more), (vec!["c", "b", "a"], false));
        assert_eq!(
            lines[1],
            json!({ "ts_ns": "20", "labels": { "pod": "b" }, "line": "b" })
        );
        let (lines, more) = newest_lines(&streams, 2).unwrap();
        assert_eq!((lines.len(), more), (2, true));
    }

    /// 16 KiB of labels on 5,000 one-byte lines would be 78 MiB.
    #[test]
    fn labels_are_weighed_before_they_are_copied() {
        let values: Vec<Value> = (0..5000).map(|n| json!([n.to_string(), "x"])).collect();
        let labels = json!({ "big": "l".repeat(16 * 1024) });
        let (lines, more) =
            newest_lines(&[json!({ "stream": labels, "values": values })], 5000).unwrap();
        assert!(
            more && lines.len() <= RESULT_MAX_BYTES / (16 * 1024),
            "{}",
            lines.len()
        );
        assert_eq!(lines[0]["ts_ns"], "4999");
    }

    #[test]
    fn a_stream_of_another_shape_is_refused() {
        for stream in [
            json!({}),
            json!({ "stream": {} }),
            json!({ "stream": {}, "values": [[1, "x"]] }),
            json!({ "stream": {}, "values": [["1"]] }),
            json!({ "stream": "a", "values": [] }),
        ] {
            let read = newest_lines(std::slice::from_ref(&stream), 9);
            assert!(read.is_none(), "{stream}");
        }
    }
}
