//! `rollout_status`: whether a workload has finished rolling out.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::scrub;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::workload::{Workload, count_pods};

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
    let pods = match args.kind {
        Workload::DaemonSet => count_pods(&client, &args.namespace, &object, |pod| {
            let owners = pod["metadata"]["ownerReferences"].as_array();
            owners.is_some_and(|all| all.iter().any(|o| o["uid"] == object["metadata"]["uid"]))
        })
        .await
        .map_err(|err| call.failed(err))?,
        Workload::Deployment | Workload::StatefulSet => None,
    };
    let status = status(args.kind, &scrub(args.kind.as_str(), object), pods);
    Ok(call.ok(&status, Some(1), Some(false)))
}

/// What `kubectl rollout status` judges, and the same verdict: the controller
/// has seen the current spec, every pod the rollout reaches runs it, every pod
/// serves and no old one is left over.
///
/// `pods` counts a DaemonSet's own. Its status counts nodes, and while a
/// surge lasts an old pod may be the available one and a new one the updated
/// one on the same node; only a second pod there tells.
fn status(kind: Workload, object: &Value, pods: Option<usize>) -> Value {
    let (spec, status) = (&object["spec"], &object["status"]);
    let count = |field: &str| status[field].as_i64().unwrap_or(0);
    let replicas = spec["replicas"].as_i64().unwrap_or(1);
    // Below its partition a StatefulSet keeps the old revision on purpose.
    let partition = &spec["updateStrategy"]["rollingUpdate"]["partition"];
    let partition = partition.as_i64().unwrap_or(0).min(replicas);
    let (desired, to_update, updated, available, total) = match kind {
        Workload::DaemonSet => {
            let desired = count("desiredNumberScheduled");
            // `None`, too many to read, completes nothing.
            let total = pods.and_then(|n| i64::try_from(n).ok());
            let total = total.map(|n| n - count("numberMisscheduled"));
            let updated = count("updatedNumberScheduled");
            (desired, desired, updated, count("numberAvailable"), total)
        }
        Workload::StatefulSet => {
            let (updated, ready) = (count("updatedReplicas"), count("readyReplicas"));
            let to_update = replicas - partition;
            (replicas, to_update, updated, ready, Some(count("replicas")))
        }
        Workload::Deployment => {
            let (updated, available) = (count("updatedReplicas"), count("availableReplicas"));
            (
                replicas,
                replicas,
                updated,
                available,
                Some(count("replicas")),
            )
        }
    };
    let generation = object["metadata"]["generation"].as_i64().unwrap_or(0);
    let observed = count("observedGeneration") >= generation;
    let complete = observed
        && updated >= to_update
        && available >= desired
        && total.is_some_and(|n| n <= desired);
    json!({
        "complete": complete,
        "desired": desired,
        "to_update": to_update,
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

    fn workload(replicas: i64, strategy: Value, status: Value) -> Value {
        json!({
            "metadata": { "generation": 3 },
            "spec": { "replicas": replicas, "updateStrategy": strategy },
            "status": status,
        })
    }

    fn deployment(observed: i64, [updated, available, total]: [i64; 3]) -> Value {
        let status = json!({
            "observedGeneration": observed, "updatedReplicas": updated,
            "availableReplicas": available, "replicas": total,
        });
        workload(2, Value::Null, status)
    }

    #[test]
    fn complete_means_every_replica_is_new_and_available() {
        for (object, complete) in [
            (deployment(3, [2, 2, 2]), true),
            (deployment(2, [2, 2, 2]), false), // spec not seen yet
            (deployment(3, [1, 2, 2]), false), // one still old
            (deployment(3, [2, 1, 2]), false), // one not available
            (deployment(3, [2, 2, 3]), false), // an old one lingers
        ] {
            let status = status(Workload::Deployment, &object, None);
            assert_eq!(status["complete"], complete, "{object}");
        }
    }

    #[test]
    fn a_partitioned_stateful_set_is_done_when_its_upper_pods_are_new() {
        for (partition, updated, ready, complete) in [
            (1, 2, 3, true),
            (1, 1, 3, false),
            (1, 2, 2, false),
            (0, 2, 3, false),
            (0, 3, 3, true),
            (9, 0, 3, true),
        ] {
            let strategy = json!({ "rollingUpdate": { "partition": partition } });
            let counts = json!({
                "observedGeneration": 3, "updatedReplicas": updated, "readyReplicas": ready,
                "replicas": 3,
            });
            let status = status(Workload::StatefulSet, &workload(3, strategy, counts), None);
            assert_eq!(
                status["complete"], complete,
                "{partition} {updated} {ready}"
            );
        }
    }

    /// One node, surging: its old pod is the available one, its new pod the
    /// updated one, and the status alone looks finished.
    #[test]
    fn a_surging_daemon_set_is_not_done_while_a_node_has_two_pods() {
        let counts = json!({
            "observedGeneration": 3, "desiredNumberScheduled": 1, "numberMisscheduled": 1,
            "updatedNumberScheduled": 1, "numberAvailable": 1,
        });
        let object = workload(1, json!({ "rollingUpdate": { "maxSurge": 1 } }), counts);
        for (pods, complete) in [(Some(2), true), (Some(3), false), (None, false)] {
            let status = status(Workload::DaemonSet, &object, pods);
            assert_eq!(status["complete"], complete, "{pods:?}");
        }
    }
}
