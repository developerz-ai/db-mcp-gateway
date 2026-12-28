//! What makes a restart unsafe, and the one patch it sends.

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
