//! `rollout_status`: whether a Deployment has finished rolling out, or failed
//! to.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::name::is_object_name;
use crate::exec::k8s::resource::DEPLOYMENTS;
use crate::exec::k8s::scrub;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::grant::EVERY_NAMESPACE;
use super::near::Named;

const TOOL: &str = crate::mcp::protocol::ROLLOUT_STATUS_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    name: String,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!("rollout status deployment/{}", args.name);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let namespace = Some(args.namespace.as_str());
    let cluster = call.read(&args.server, namespace, &EVERY_NAMESPACE)?;
    call.check_namespace(namespace)?;
    if !is_object_name(&args.name) {
        return Err(call.invalid(
            "`name` takes the bare name of one Deployment, e.g. \"web\", without its kind",
        ));
    }
    let path = DEPLOYMENTS
        .path(namespace, Some(&args.name))
        .map_err(|err| call.failed(err))?;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let object = match client.get(&path).await {
        Ok(object) => object,
        Err(err) => {
            let named = Named {
                resource: &DEPLOYMENTS,
                namespace,
                name: &args.name,
            };
            let refused = call.failed_to("get", DEPLOYMENTS.plural, err);
            let grant = &cluster.constraints;
            return Err(call.or_near(refused, &client, grant, named).await);
        }
    };
    let status = status(&scrub("Deployment", object));
    Ok(call.ok(&status, Some(1), Some(false)))
}

/// What `kubectl rollout status` judges, and the same verdict: the controller
/// has seen the current spec, every replica runs it and is available, and no
/// old one is left over. Or the controller gave up: `failed`, for good, since
/// it makes no further progress on that spec.
fn status(object: &Value) -> Value {
    let status = &object["status"];
    let count = |field: &str| status[field].as_i64().unwrap_or(0);
    let desired = object["spec"]["replicas"].as_i64().unwrap_or(1);
    let (updated, available) = (count("updatedReplicas"), count("availableReplicas"));
    let total = count("replicas");
    let generation = object["metadata"]["generation"].as_i64().unwrap_or(0);
    let observed = count("observedGeneration") >= generation;
    let complete = observed && updated >= desired && total <= updated && available >= updated;
    json!({
        "complete": complete,
        "failed": !complete && observed && deadline_exceeded(status),
        "desired": desired,
        "updated": updated,
        "available": available,
        "total": total,
        "observed_current_spec": observed,
        "conditions": status["conditions"],
    })
}

/// The controller's own word that it stopped trying: a `Progressing`
/// condition with the reason `kubectl rollout status` exits on.
fn deadline_exceeded(status: &Value) -> bool {
    let mut conditions = status["conditions"].as_array().into_iter().flatten();
    conditions.any(|c| c["type"] == "Progressing" && c["reason"] == "ProgressDeadlineExceeded")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn complete_means_every_replica_is_new_and_available() {
        for (observed, [updated, available, total], complete) in [
            (3, [2, 2, 2], true),
            (2, [2, 2, 2], false), // spec not seen yet
            (3, [1, 2, 2], false), // one still old
            (3, [2, 1, 2], false), // one not available
            (3, [2, 2, 3], false), // an old one lingers
            (3, [3, 2, 3], false), // scaling down: one too many is not available
        ] {
            let object = json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 2 },
                "status": {
                    "observedGeneration": observed, "updatedReplicas": updated,
                    "availableReplicas": available, "replicas": total,
                },
            });
            assert_eq!(status(&object)["complete"], complete, "{object}");
        }
    }

    #[test]
    fn a_deadline_exceeded_at_the_current_spec_is_a_failure() {
        let stalled = json!({ "type": "Progressing", "status": "False",
                              "reason": "ProgressDeadlineExceeded" });
        for (observed, conditions, failed) in [
            (3, json!([stalled]), true),
            (2, json!([stalled]), false), // the verdict was on an earlier spec
            (
                3,
                json!([{ "type": "Progressing", "reason": "NewReplicaSetAvailable" }]),
                false,
            ),
            (3, Value::Null, false),
        ] {
            let object = json!({
                "metadata": { "generation": 3 },
                "spec": { "replicas": 2 },
                "status": {
                    "observedGeneration": observed, "updatedReplicas": 1,
                    "availableReplicas": 1, "replicas": 2, "conditions": conditions,
                },
            });
            let status = status(&object);
            assert_eq!(status["failed"], failed, "{object}");
            assert_eq!(status["complete"], false, "{object}");
        }
    }
}
