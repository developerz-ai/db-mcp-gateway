//! `k8s_logs`: the tail of one container's log. Bounded by the API server
//! (`tailLines`, `limitBytes`), never followed. What an application prints is
//! shown as printed.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::name::is_label;
use crate::exec::k8s::resource::namespaced_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};

const TOOL: &str = crate::mcp::protocol::K8S_LOGS_TOOL;
const DEFAULT_LINES: u32 = 200;
const MAX_LINES: u32 = 5000;
const MAX_BYTES: usize = 256 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    pod: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    tail_lines: Option<u32>,
    #[serde(default)]
    since_seconds: Option<u32>,
    /// The container's previous, terminated instance.
    #[serde(default)]
    previous: bool,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let container = args.container.as_deref().unwrap_or("-");
    let what = format!(
        "logs pod/{} container={container} previous={}",
        args.pod, args.previous
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.read(&args.server, &args.namespace)?;
    if args.container.as_deref().is_some_and(|c| !is_label(c)) {
        return Err(call.invalid("`container` is not a container name"));
    }
    if args.since_seconds == Some(0) {
        return Err(call.invalid("`since_seconds` must be at least 1"));
    }
    let grant = &cluster.constraints;
    let lines = call
        .limit(
            "tail_lines",
            args.tail_lines,
            DEFAULT_LINES,
            grant,
            MAX_LINES,
        )?
        .to_string();
    let pod = namespaced_path("v1", &args.namespace, "pods", Some(&args.pod))
        .map_err(|err| call.failed(err))?;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let since = args.since_seconds.map(|s| s.to_string());
    // One byte past the cap, so a log that ends exactly there is not cut.
    let bytes = (MAX_BYTES + 1).to_string();
    let mut query = vec![
        ("tailLines", lines.as_str()),
        ("limitBytes", bytes.as_str()),
        ("timestamps", "true"),
    ];
    if let Some(container) = &args.container {
        query.push(("container", container));
    }
    if let Some(since) = &since {
        query.push(("sinceSeconds", since));
    }
    if args.previous {
        query.push(("previous", "true"));
    }
    let (log, truncated) = client
        .get_text(&format!("{pod}/log"), &query, MAX_BYTES)
        .await
        .map_err(|err| call.failed(err))?;
    let rows = log.lines().count();
    let payload = json!({ "log": log, "truncated": truncated });
    Ok(call.ok(&payload, Some(rows), Some(truncated)))
}
