//! `rollout_status`: whether a workload has finished rolling out.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::workload::Workload;

const TOOL: &str = crate::mcp::protocol::ROLLOUT_STATUS_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    kind: Workload,
    name: String,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!("rollout status {}/{}", args.kind.as_str(), args.name);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.read(&args.server, &args.namespace)?;
    let path = args
        .kind
        .path(&args.namespace, &args.name)
        .map_err(|err| call.failed(err))?;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let object = client
        .get(&path, &[])
        .await
        .map_err(|err| call.failed(err))?;
    Ok(call.ok(&status(args.kind, &object), Some(1), Some(false)))
}

/// The counts `kubectl rollout status` judges, and the same verdict: the
/// controller has seen the current spec, every replica runs it, every one is
/// available and no old one is left.
fn status(kind: Workload, object: &Value) -> Value {
    let (spec, status) = (&object["spec"], &object["status"]);
    let count = |field: &str| status[field].as_i64().unwrap_or(0);
    let (desired, updated, available, total) = match kind {
        Workload::DaemonSet => (
            count("desiredNumberScheduled"),
            count("updatedNumberScheduled"),
            count("numberAvailable"),
            count("updatedNumberScheduled"),
        ),
        Workload::Deployment | Workload::StatefulSet => (
            spec["replicas"].as_i64().unwrap_or(1),
            count("updatedReplicas"),
            count("availableReplicas"),
            count("replicas"),
        ),
    };
    let generation = object["metadata"]["generation"].as_i64().unwrap_or(0);
    let observed = count("observedGeneration") >= generation;
    let complete = observed && updated >= desired && available >= desired && total <= updated;
    json!({
        "complete": complete,
        "desired": desired,
        "updated": updated,
        "available": available,
        "total": total,
        "observed_current_spec": observed,
        "conditions": status["conditions"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment(generation: i64, observed: i64, counts: [i64; 3]) -> Value {
        json!({
            "metadata": { "generation": generation },
            "spec": { "replicas": 2 },
            "status": {
                "observedGeneration": observed, "updatedReplicas": counts[0],
                "availableReplicas": counts[1], "replicas": counts[2],
            },
        })
    }

    #[test]
    fn complete_means_every_replica_is_new_and_available() {
        for (object, complete) in [
            (deployment(3, 3, [2, 2, 2]), true),
            (deployment(4, 3, [2, 2, 2]), false), // spec not seen yet
            (deployment(3, 3, [1, 2, 2]), false), // one still old
            (deployment(3, 3, [2, 1, 2]), false), // one not available
            (deployment(3, 3, [2, 2, 3]), false), // an old one lingers
        ] {
            assert_eq!(
                status(Workload::Deployment, &object)["complete"],
                complete,
                "{object}"
            );
        }
    }
}
