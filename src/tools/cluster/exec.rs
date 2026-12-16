//! `k8s_exec`: run one command in a container, stdin closed, output capped.
//!
//! A command reaches whatever its container reaches: mounted Secrets, its
//! environment, its service account, its databases. No other limit of the
//! gateway holds inside it, so nothing runs unless the operator's `exec:`
//! list allows that exact argv in that namespace (or, there, any).

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::exec::k8s::exec_stream::{handshake_headers, read_output};
use crate::exec::k8s::name::is_label;
use crate::exec::k8s::resource::namespaced_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{Answer, Call, audited, header};
use super::failure::refused;

const TOOL: &str = crate::mcp::protocol::K8S_EXEC_TOOL;
const OUTPUT_MAX_BYTES: usize = 256 * 1024;
const ARGV_MAX: usize = 64;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    pod: String,
    #[serde(default)]
    container: Option<String>,
    /// The argv itself: no shell unless the argv starts one.
    command: Vec<String>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!(
        "exec pod/{} container={} argv={}",
        args.pod,
        args.container.as_deref().unwrap_or("-"),
        json!(args.command)
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    if args.command.is_empty() || args.command.len() > ARGV_MAX {
        return Err(call.invalid("`command` must be an argv of 1 to 64 strings"));
    }
    if args.container.as_deref().is_some_and(|c| !is_label(c)) {
        return Err(call.invalid("`container` is not a container name"));
    }
    if !cluster.target.allows_exec(&args.namespace, &args.command) {
        return Err(refused(
            OutcomeCode::Forbidden,
            "this command is not in the server's `exec` list for the namespace",
            "the operator adds the exact argv to the gateway config",
        ));
    }
    let pod = namespaced_path("v1", &args.namespace, "pods", Some(&args.pod))
        .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let mut query = vec![("stdout", "true"), ("stderr", "true")];
    query.extend(args.command.iter().map(|word| ("command", word.as_str())));
    if let Some(container) = &args.container {
        query.push(("container", container));
    }
    let headers = handshake_headers().map_err(|err| call.unsent(err))?;
    let stream = client
        .upgrade(&format!("{pod}/exec"), &query, headers)
        .await
        .map_err(|err| call.failed_write(err))?;
    // The command keeps running in the container when the wait ends here.
    let output = tokio::time::timeout(client.remaining(), read_output(stream, OUTPUT_MAX_BYTES))
        .await
        .unwrap_or(Err(ClusterError::Timeout))
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({
        "stdout": output.stdout,
        "stderr": output.stderr,
        "exit_code": output.exit_code,
        "truncated": output.truncated,
    });
    Ok(call.changed(&payload, false))
}
