//! `k8s_scale`: set a Deployment's or StatefulSet's replica count. Refused
//! where scaling down would delete a claim.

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
use super::restart::OWNS_CLAIMS;
use super::workload::Workload;

const TOOL: &str = crate::mcp::protocol::K8S_SCALE_TOOL;
/// More replicas than an incident asks for is a typo.
const MAX_REPLICAS: u32 = 100;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    kind: Workload,
    name: String,
    replicas: u32,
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
        "scale {}/{} replicas={} dry_run={}",
        args.kind.as_str(),
        args.name,
        args.replicas,
        args.dry_run
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    if args.kind == Workload::DaemonSet {
        return Err(call.invalid("a daemonset has no replica count"));
    }
    if args.replicas > MAX_REPLICAS {
        return Err(call.invalid("`replicas` must be at most 100"));
    }
    let path = args
        .kind
        .path(&args.namespace, &args.name)
        .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let object = client
        .get(&path, &[])
        .await
        .map_err(|err| call.unsent(err))?;
    let current = object["spec"]["replicas"].as_u64().unwrap_or(1);
    if u64::from(args.replicas) < current
        && let Some(why) = deletes_claims(&object["spec"])
    {
        return Err(call.unsafe_operation(why));
    }
    let patch = json!({
        // Ties the write to the spec just judged: a retention policy or a
        // count changed since then is a conflict, not a surprise.
        "metadata": { "resourceVersion": object["metadata"]["resourceVersion"] },
        "spec": { "replicas": args.replicas },
    });
    client
        .write(
            Write::MergePatch,
            &format!("{path}/scale"),
            &patch,
            args.dry_run,
        )
        .await
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({
        "scaled": format!("{}/{}", args.kind.as_str(), args.name),
        "from": current,
        "to": args.replicas,
        "dry_run": args.dry_run,
    });
    Ok(call.changed(&payload, args.dry_run))
}

/// Why fewer replicas would delete a claim, if they would.
fn deletes_claims(spec: &Value) -> Option<&'static str> {
    if spec["persistentVolumeClaimRetentionPolicy"]["whenScaled"] == "Delete" {
        return Some(
            "this statefulset deletes its PersistentVolumeClaims when scaled down \
             (whenScaled: Delete)",
        );
    }
    has_pod_owned_claims(&spec["template"]["spec"]).then_some(OWNS_CLAIMS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scale_down_that_deletes_claims_is_seen() {
        let policy =
            |when| json!({ "persistentVolumeClaimRetentionPolicy": { "whenScaled": when } });
        assert!(deletes_claims(&policy("Delete")).is_some());
        assert!(deletes_claims(&policy("Retain")).is_none());
        assert!(deletes_claims(&json!({})).is_none());
        let ephemeral = json!({ "template": { "spec": { "volumes": [{ "ephemeral": {} }] } } });
        assert_eq!(deletes_claims(&ephemeral), Some(OWNS_CLAIMS));
    }
}
