//! `k8s_restart`: a rolling restart of a Deployment, the way `kubectl rollout
//! restart` does it: a timestamp on the pod template. The Deployment's own
//! strategy replaces the pods.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::k8s::resource::{has_pod_owned_claims, object_path};
use crate::exec::k8s::{ClusterClient, ClusterError, Write};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};
use super::list::{SCAN_ITEMS, list};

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
    if spec["paused"] == true || spec["replicas"] == 0 {
        return Err(call.unsafe_operation(
            "a restart would replace no pod: the Deployment is paused or scaled to zero",
        ));
    }
    let claims = pods_may_own_claims(&client, namespace, &object);
    let claims = claims.await.map_err(|err| call.unsent(err))?;
    if claims || has_pod_owned_claims(&spec["template"]["spec"]) {
        return Err(call.unsafe_operation(
            "its pods own, or could not all be checked for, ephemeral PersistentVolumeClaims, \
             which are deleted with the pod",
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

/// Whether a live pod of `deployment` owns a claim, or there are too many to
/// tell. The template does not say: a pod of an earlier revision may hold a
/// claim the template no longer names. A pod is the Deployment's when a
/// ReplicaSet of the Deployment controls it; the labels alone also pick pods
/// that a restart leaves alone.
async fn pods_may_own_claims(
    client: &ClusterClient,
    namespace: &str,
    deployment: &Value,
) -> Result<bool, ClusterError> {
    let uid = deployment["metadata"]["uid"].as_str();
    let uid = uid.ok_or(ClusterError::Malformed)?;
    let labels = label_selector(&deployment["spec"]["selector"]).ok_or(ClusterError::Malformed)?;
    let selectors = [("labelSelector", Some(labels.as_str()))];
    let path = object_path("apps/v1", Some(namespace), "replicasets", None)?;
    let own = |set: Value| {
        let uid = (controller(&set) == Some(uid)).then(|| set["metadata"]["uid"].as_str());
        uid.flatten().map(str::to_owned)
    };
    let sets = list(
        client,
        (&path, "ReplicaSet"),
        &selectors,
        None,
        SCAN_ITEMS,
        own,
    )
    .await?;
    let path = object_path("v1", Some(namespace), "pods", None)?;
    let owns_claim = |pod: Value| {
        let of = |set: &Option<String>| set.is_some() && set.as_deref() == controller(&pod);
        pod["metadata"]["deletionTimestamp"].is_null()
            && has_pod_owned_claims(&pod["spec"])
            && sets.items.iter().any(of)
    };
    let pods = list(
        client,
        (&path, "Pod"),
        &selectors,
        None,
        SCAN_ITEMS,
        owns_claim,
    )
    .await?;
    Ok(sets.more || pods.more || pods.items.contains(&true))
}

/// The uid of the object that controls `object`.
fn controller(object: &Value) -> Option<&str> {
    let owners = object["metadata"]["ownerReferences"].as_array()?;
    let owner = owners.iter().find(|owner| owner["controller"] == true)?;
    owner["uid"].as_str()
}

/// An object's `selector` as the query parameter spells it. `None` for one
/// that is empty or not understood: either would pick pods of others.
fn label_selector(selector: &Value) -> Option<String> {
    let mut parts = Vec::new();
    for (label, value) in selector["matchLabels"].as_object().into_iter().flatten() {
        parts.push(format!("{label}={}", value.as_str()?));
    }
    for rule in selector["matchExpressions"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let label = rule["key"].as_str()?;
        let values = rule["values"].as_array().into_iter().flatten();
        let values = values.map(Value::as_str).collect::<Option<Vec<_>>>()?;
        parts.push(match rule["operator"].as_str()? {
            "In" => format!("{label} in ({})", values.join(",")),
            "NotIn" => format!("{label} notin ({})", values.join(",")),
            "Exists" => label.to_owned(),
            "DoesNotExist" => format!("!{label}"),
            _ => return None,
        });
    }
    (!parts.is_empty()).then(|| parts.join(","))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_selector_is_spelled_whole_or_not_at_all() {
        let rule = |op: &str| json!({ "key": "tier", "operator": op, "values": ["a", "b"] });
        let rules = json!([
            rule("In"),
            rule("NotIn"),
            rule("Exists"),
            rule("DoesNotExist")
        ]);
        let selector = json!({ "matchLabels": { "app": "web" }, "matchExpressions": rules });
        assert_eq!(
            label_selector(&selector).as_deref(),
            Some("app=web,tier in (a,b),tier notin (a,b),tier,!tier")
        );
        for unusable in [
            json!({}),
            Value::Null,
            json!({ "matchExpressions": [rule("Gt")] }),
        ] {
            assert_eq!(label_selector(&unusable), None);
        }
    }
}
