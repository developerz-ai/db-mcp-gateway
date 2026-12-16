//! `k8s_delete_pod`: delete one pod a controller will replace. A pod nothing
//! recreates, or one whose claims go with it, is refused.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::Write;
use crate::exec::k8s::resource::{has_pod_owned_claims, namespaced_path};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::restart::OWNS_CLAIMS;

const TOOL: &str = crate::mcp::protocol::K8S_DELETE_POD_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    pod: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!("delete pod/{} dry_run={}", args.pod, args.dry_run);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    let path = namespaced_path("v1", &args.namespace, "pods", Some(&args.pod))
        .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let pod = client
        .get(&path, &[])
        .await
        .map_err(|err| call.unsent(err))?;
    if !is_replaced(&pod) {
        return Err(call.unsafe_operation(
            "nothing would replace this pod: it is not owned by a ReplicaSet, StatefulSet, \
             DaemonSet or ReplicationController",
        ));
    }
    if has_pod_owned_claims(&pod["spec"]) {
        return Err(call.unsafe_operation(OWNS_CLAIMS));
    }
    // The uid pins the delete to the pod just judged: a stateful pod comes
    // back under the same name.
    let options = json!({
        "apiVersion": "v1",
        "kind": "DeleteOptions",
        "preconditions": { "uid": pod["metadata"]["uid"] },
    });
    client
        .write(Write::Delete, &path, &options, args.dry_run)
        .await
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({ "deleted": format!("pod/{}", args.pod), "dry_run": args.dry_run });
    Ok(call.changed(&payload, args.dry_run))
}

/// Owned by a controller known to make another in its place. A Job may count
/// the deletion as a failure and end; what some operator's kind does is
/// anyone's guess.
fn is_replaced(pod: &Value) -> bool {
    let owners = pod["metadata"]["ownerReferences"].as_array();
    owners.into_iter().flatten().any(|owner| {
        let kind = (owner["apiVersion"].as_str(), owner["kind"].as_str());
        owner["controller"] == true
            && matches!(
                kind,
                (
                    Some("apps/v1"),
                    Some("ReplicaSet" | "StatefulSet" | "DaemonSet")
                ) | (Some("v1"), Some("ReplicationController"))
            )
    })
}
