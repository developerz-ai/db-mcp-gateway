//! `k8s_restart`: a rolling restart of a Deployment, the way `kubectl rollout
//! restart` does it: a timestamp on the pod template. The Deployment's own
//! strategy replaces the pods. Refused where a replaced pod could take data
//! with it, or where the restart would not happen at all.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::Write;
use crate::exec::k8s::resource::object_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};

const TOOL: &str = crate::mcp::protocol::K8S_RESTART_TOOL;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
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
    let what = format!("restart deployment/{} dry_run={}", args.name, args.dry_run);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    let (namespace, name) = (args.namespace.as_str(), Some(args.name.as_str()));
    let path = object_path("apps/v1", Some(namespace), "deployments", name)
        .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let object = client.get(&path).await.map_err(|err| call.unsent(err))?;
    let spec = &object["spec"];
    if !object["metadata"]["deletionTimestamp"].is_null() {
        return Err(call.unsafe_operation(
            "the Deployment is being deleted; its controller starts no rollout",
        ));
    }
    if spec["paused"] == true || spec["replicas"] == 0 {
        return Err(call.unsafe_operation(
            "a restart would replace no pod: the Deployment is paused or scaled to zero",
        ));
    }
    if mounts_claims(&spec["template"]["spec"]) {
        return Err(call.unsafe_operation(
            "its pods mount PersistentVolumeClaims, which a replaced pod can take with it",
        ));
    }
    if !all_current(&object) {
        return Err(call.unsafe_operation(
            "pods of an earlier template are still running, and the template alone does not say \
             what they mount; wait until rollout_status shows every replica updated",
        ));
    }
    let at = chrono::Utc::now().to_rfc3339();
    let patch = json!({
        // Refused as a conflict when the Deployment changed since it was read.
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
        "restarted": format!("deployment/{}", args.name),
        "dry_run": args.dry_run,
        "follow": "rollout_status",
    });
    Ok(call.changed(&payload, args.dry_run))
}

/// Whether a pod of this spec mounts a PersistentVolumeClaim: replaced, it
/// can take the claim with it (an `ephemeral` volume's claim, or one whose
/// owner reference names the pod). Nobody can tell which from the template, so
/// every claim counts.
fn mounts_claims(pod_spec: &Value) -> bool {
    let mut volumes = pod_spec["volumes"].as_array().into_iter().flatten();
    volumes.any(|v| !v["persistentVolumeClaim"].is_null() || !v["ephemeral"].is_null())
}

/// Whether every pod the Deployment runs is of its current template, which
/// [`mounts_claims`] judged: the controller has seen that template, and no
/// replica is of another.
fn all_current(deployment: &Value) -> bool {
    let status = &deployment["status"];
    let generation = deployment["metadata"]["generation"].as_i64();
    let observed = status["observedGeneration"].as_i64() >= generation;
    let count = |field: &str| status[field].as_i64().unwrap_or(0);
    observed && count("replicas") <= count("updatedReplicas")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn any_claim_counts() {
        for volume in [
            json!({ "name": "a", "ephemeral": {} }),
            json!({ "name": "a", "persistentVolumeClaim": { "claimName": "data" } }),
        ] {
            assert!(mounts_claims(
                &json!({ "volumes": [{ "name": "b" }, volume] })
            ));
        }
        assert!(!mounts_claims(
            &json!({ "volumes": [{ "name": "b", "emptyDir": {} }] })
        ));
        assert!(!mounts_claims(&Value::Null));
    }

    #[test]
    fn a_pod_of_an_earlier_template_is_not_current() {
        for (observed, [updated, total], current) in [
            (3, [2, 2], true),
            (3, [3, 2], true), // a surge pod, of the current template
            (2, [2, 2], false),
            (3, [1, 2], false),
        ] {
            let object = json!({
                "metadata": { "generation": 3 },
                "status": { "observedGeneration": observed, "updatedReplicas": updated,
                            "replicas": total },
            });
            assert_eq!(all_current(&object), current, "{object}");
        }
        assert!(!all_current(&json!({ "metadata": { "generation": 1 } })));
    }
}
