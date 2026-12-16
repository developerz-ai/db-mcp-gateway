//! `k8s_restart`: a rolling restart, the way `kubectl rollout restart` does
//! it: a timestamp on the pod template. The workload's own strategy replaces
//! the pods.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::Write;
use crate::exec::k8s::resource::has_pod_owned_claims;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::workload::{Workload, count_pods};

const TOOL: &str = crate::mcp::protocol::K8S_RESTART_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    kind: Workload,
    name: String,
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
    let what = format!(
        "restart {}/{} dry_run={}",
        args.kind.as_str(),
        args.name,
        args.dry_run
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    let path = args
        .kind
        .path(&args.namespace, &args.name)
        .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let object = client
        .get(&path, &[])
        .await
        .map_err(|err| call.unsent(err))?;
    let spec = &object["spec"];
    if spec["updateStrategy"]["type"] == "OnDelete" || spec["paused"] == true {
        return Err(call.unsafe_operation(
            "a restart would replace no pod: the workload is paused or its update strategy is \
             OnDelete",
        ));
    }
    // The pods as well as the template: those of an earlier revision may hold
    // claims the template no longer names.
    let owning = count_pods(&client, &args.namespace, &object, |pod| {
        has_pod_owned_claims(&pod["spec"])
    });
    let owning = owning.await.map_err(|err| call.unsent(err))?;
    if has_pod_owned_claims(&spec["template"]["spec"]) || owning != Some(0) {
        return Err(call.unsafe_operation(
            "its pods own, or could not all be checked for, ephemeral PersistentVolumeClaims, \
             which are deleted with the pod",
        ));
    }
    let at = chrono::Utc::now().to_rfc3339();
    let patch = json!({
        // Refused as a conflict when the workload changed since it was read.
        "metadata": { "resourceVersion": object["metadata"]["resourceVersion"] },
        "spec": { "template": { "metadata": { "annotations": {
            "kubectl.kubernetes.io/restartedAt": at,
        }}}},
    });
    client
        .write(Write::MergePatch, &path, &patch, args.dry_run)
        .await
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({
        "restarted": format!("{}/{}", args.kind.as_str(), args.name),
        "dry_run": args.dry_run,
        "follow": "rollout_status",
    });
    Ok(call.changed(&payload, args.dry_run))
}
