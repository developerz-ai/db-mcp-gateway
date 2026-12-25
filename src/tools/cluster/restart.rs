//! `k8s_restart`: a rolling restart of a Deployment that cannot lose a claim.
//!
//! Claim safety is decided from the PVCs the API server holds for the whole
//! namespace, not from a scan of pods: a claim owned by a Pod is deleted with
//! that Pod, whether the claim came from an `ephemeral` volume template, a
//! plain `persistentVolumeClaim`, an older ReplicaSet's pod, or a pod the
//! current ReplicaSet would adopt. If any such claim exists, nothing is sent.
//! StatefulSets and DaemonSets are refused: their strategies replace fewer
//! pods than a restart claims to.

use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::answer_memory::{AnswerMemory, Checkpoint};
use crate::exec::k8s::resource::object_path;
use crate::exec::k8s::{BODY_MAX_BYTES, ClusterClient, ClusterError, Page, Write, tree};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};

const TOOL: &str = crate::mcp::protocol::K8S_RESTART_TOOL;
/// The annotation `kubectl rollout restart` sets; the Deployment's own strategy
/// then replaces its pods.
const RESTARTED_AT: &str = "kubectl.kubernetes.io/restartedAt";
/// A list that cannot be read in full is not a safety proof. This bounds one
/// page's bytes, not the number of objects inspected: every page of PVCs is
/// walked, and a page that cannot be read refuses the restart.
const CLAIM_SCAN_BYTES: usize = BODY_MAX_BYTES;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    deployment: String,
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
        "restart deployment/{}/{} dry_run={}",
        args.namespace, args.deployment, args.dry_run
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    call.check_namespace(Some(&args.namespace))?;
    let deployment_path = object_path(
        "apps/v1",
        Some(&args.namespace),
        "deployments",
        Some(args.deployment.as_str()),
    )
    .map_err(|err| call.unsent(err))?;
    let pvcs_path = object_path("v1", Some(&args.namespace), "persistentvolumeclaims", None)
        .map_err(|err| call.unsent(err))?;
    // The intent is committed before any request, including the reads that
    // judge safety: the call is attributed even when it refuses below.
    let client = call.open(&cluster, Access::ReadWrite).await?;

    let deployment = match client.get(&deployment_path).await {
        Ok(object) => object,
        // A StatefulSet or DaemonSet of that name has no Deployment object, so
        // the first GET is a 404. Judge the actual target before answering
        // not_found: the caller is owed the unsafe_operation refusal that says
        // why other workload kinds cannot be restarted here.
        Err(ClusterError::NotFound) => {
            for resource in [
                crate::exec::k8s::resource::Resource::served("StatefulSet"),
                crate::exec::k8s::resource::Resource::served("DaemonSet"),
            ]
            .into_iter()
            .flatten()
            {
                let path = resource
                    .path(Some(&args.namespace), Some(args.deployment.as_str()))
                    .map_err(|err| call.unsent(err))?;
                if let Ok(object) = client.get(&path).await
                    && let Some(why) = unsafe_reason(&object)
                {
                    return Err(call.unsafe_operation(why));
                }
            }
            return Err(call.unsent(ClusterError::NotFound));
        }
        Err(err) => return Err(call.unsent(err)),
    };
    if let Some(why) = unsafe_reason(&deployment) {
        return Err(call.unsafe_operation(why));
    }

    // A claim owned by a Pod is removed with it. Namespace-wide, so an older
    // ReplicaSet's pod or an orphan the current ReplicaSet adopts cannot hide
    // behind the current template; no pod/RS list can go stale before the patch.
    if owns_a_claim(&client, &pvcs_path, &call).await? {
        return Err(call.unsafe_operation(
            "a pod-owned volume claim exists in this namespace; deleting any pod could delete its data",
        ));
    }

    let version = deployment["metadata"]["resourceVersion"]
        .as_str()
        .filter(|version| !version.is_empty())
        .ok_or_else(|| call.unsent(ClusterError::Malformed))?;
    let patch = restart_patch(version, &Utc::now().to_rfc3339());
    // A dry run sends nothing at all: the API server is not asked even for a
    // dryRun=All patch, so no mutation-shaped request leaves the gateway.
    if !args.dry_run {
        client
            .write(Write::MergePatch, &deployment_path, &patch, false)
            .await
            .map_err(|err| call.failed_write(err))?;
    }
    let payload = json!({
        "deployment": args.deployment,
        "namespace": args.namespace,
        "dry_run": args.dry_run,
    });
    Ok(call.changed(&payload, args.dry_run))
}

/// The patch a restart sends. The precondition ties it to the object judged
/// above; the annotation lets that object's own strategy replace its pods.
fn restart_patch(version: &str, stamp: &str) -> Value {
    json!({
        "metadata": { "resourceVersion": version },
        "spec": { "template": { "metadata": { "annotations": { RESTARTED_AT: stamp } } } }
    })
}

/// Why this Deployment cannot be safely restarted, or `None`. A target of the
/// wrong kind, one being deleted, a paused one, and one scaled to zero would
/// all accept the patch while replacing no pod.
fn unsafe_reason(deployment: &Value) -> Option<&'static str> {
    let kind = deployment["kind"].as_str().unwrap_or_default();
    if kind != "Deployment" {
        return Some(
            "only a Deployment can be restarted here; a StatefulSet partition or a DaemonSet \
             OnDelete strategy replaces fewer pods than this tool claims",
        );
    }
    if deployment["metadata"]["deletionTimestamp"].is_string() {
        return Some("this Deployment is being deleted; its controller will not start a rollout");
    }
    let spec = &deployment["spec"];
    if spec["paused"].as_bool() == Some(true) {
        return Some("this Deployment is paused; the annotation would replace no pod");
    }
    match spec["replicas"].as_i64() {
        Some(0) => Some("this Deployment has zero replicas; the annotation would replace no pod"),
        // An absent `replicas` is the API default of one. A malformed value is
        // not a safety proof either.
        Some(n) if n > 0 => None,
        _ => Some(
            "the Deployment's replica count is not a positive number; claim safety is unproven",
        ),
    }
}

/// Whether any PVC in the namespace is owned by a Pod. `Ok(false)` only when
/// every page was read and none had such an owner: an unreadable or truncated
/// answer is an error, which the caller treats as an unproven claim safety.
async fn owns_a_claim(
    client: &ClusterClient,
    path: &str,
    call: &Call<'_>,
) -> Result<bool, super::call::Refused> {
    let (before, memory) = (Checkpoint::here(), AnswerMemory::current());
    let result = scan_owned_claims(client, path, memory.as_ref()).await;
    if result.is_err() {
        before.restore();
    }
    result.map_err(|err| call.unsent(err))
}

async fn scan_owned_claims(
    client: &ClusterClient,
    path: &str,
    memory: Option<&AnswerMemory>,
) -> Result<bool, ClusterError> {
    let mut next: Option<String> = None;
    loop {
        let token;
        let query: &[(&str, &str)] = match &next {
            Some(value) => {
                token = value.as_str();
                &[("continue", token)]
            }
            None => &[],
        };
        let text = client.get_page(path, query, CLAIM_SCAN_BYTES).await?;
        let owned = {
            let page = Page::of(&text)?;
            for item in &page.items {
                let claim = tree(item.get().as_bytes(), memory)?;
                if owned_by_pod(&claim) {
                    return Ok(true);
                }
            }
            page.next
        };
        match owned {
            Some(token) => next = Some(token),
            None => return Ok(false),
        }
    }
}

/// A claim with a Pod owner is deleted when that pod goes, whatever volume
/// named it and whichever owner the API server marked as the controller:
/// `controller: false` and absent `controller` references are garbage-collected
/// too when their Pod is deleted (Kubernetes deletes dependents by owner UID).
fn owned_by_pod(claim: &Value) -> bool {
    claim["metadata"]["ownerReferences"]
        .as_array()
        .is_some_and(|owners| {
            owners
                .iter()
                .any(|owner| owner["kind"].as_str() == Some("Pod"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn deployment() -> Value {
        json!({
            "kind": "Deployment",
            "metadata": { "name": "web", "resourceVersion": "12" },
            "spec": { "replicas": 2, "paused": false }
        })
    }

    #[test]
    fn a_healthy_deployment_passes() {
        assert_eq!(unsafe_reason(&deployment()), None);
        // An absent `replicas` is not a proof of a positive count; the API
        // server fills it in, so a missing one is malformed and refused.
        let mut missing = deployment();
        missing["spec"].as_object_mut().unwrap().remove("replicas");
        assert!(unsafe_reason(&missing).is_some());
    }

    #[test]
    fn a_deletion_timestamp_is_refused() {
        let mut object = deployment();
        object["metadata"]["deletionTimestamp"] = "2026-01-01T00:00:00Z".into();
        assert!(unsafe_reason(&object).is_some());
    }

    #[test]
    fn paused_and_zero_replica_deployments_are_refused() {
        let mut paused = deployment();
        paused["spec"]["paused"] = true.into();
        assert!(unsafe_reason(&paused).is_some());
        let mut zero = deployment();
        zero["spec"]["replicas"] = 0.into();
        assert!(unsafe_reason(&zero).is_some());
    }

    #[test]
    fn other_kinds_and_bad_replica_counts_are_refused() {
        for kind in ["StatefulSet", "DaemonSet", "", "Widget"] {
            let mut object = deployment();
            object["kind"] = kind.into();
            assert!(unsafe_reason(&object).is_some(), "{kind}");
        }
        let mut bad = deployment();
        bad["spec"]["replicas"] = json!("two");
        assert!(unsafe_reason(&bad).is_some());
    }

    #[test]
    fn an_ephemeral_claims_pod_owner_is_detected() {
        // The API server gives an ephemeral volumeClaimTemplate's PVC a
        // controller owner reference to the pod that made it.
        let claim = json!({
            "kind": "PersistentVolumeClaim",
            "metadata": { "ownerReferences": [
                { "kind": "Pod", "name": "web-abc", "controller": true }
            ] }
        });
        assert!(owned_by_pod(&claim));
    }

    #[test]
    fn a_pod_owned_claim_is_detected_among_other_owners() {
        let claim = json!({
            "metadata": { "ownerReferences": [
                { "kind": "ReplicaSet", "controller": true },
                { "kind": "Pod", "controller": true }
            ] }
        });
        assert!(owned_by_pod(&claim));
        // False and absent `controller` are still owner references: deleting
        // the Pod garbage-collects the claim.
        for owner in [
            json!({ "kind": "Pod", "controller": false }),
            json!({ "kind": "Pod" }),
        ] {
            assert!(owned_by_pod(
                &json!({ "metadata": { "ownerReferences": [owner] } })
            ));
        }
        let safe = json!({
            "metadata": { "ownerReferences": [{ "kind": "ReplicaSet", "controller": true }] }
        });
        assert!(!owned_by_pod(&safe));
        assert!(!owned_by_pod(&json!({ "metadata": {} })));
        assert!(!owned_by_pod(&json!({})));
    }

    #[test]
    fn the_patch_sets_the_annotation_and_the_resource_version() {
        let stamp = "2026-12-17T00:00:00Z";
        let patch = restart_patch("12", stamp);
        assert_eq!(patch["metadata"]["resourceVersion"], "12");
        assert_eq!(
            patch["spec"]["template"]["metadata"]["annotations"][RESTARTED_AT],
            stamp
        );
    }
}
