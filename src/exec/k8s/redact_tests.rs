//! One full object of each kind served: what is not on its kind's allowlist
//! never comes back, wherever a value is planted, and what names, counts and
//! states the object does.

use proptest::prelude::*;
use serde_json::{Value, json};

use super::*;
use crate::exec::k8s::resource::SERVED;

fn pod_spec() -> Value {
    json!({
        "serviceAccountName": "web", "nodeName": "n1", "restartPolicy": "Always",
        "nodeSelector": { "disk": "ssd" },
        "tolerations": [{ "key": "gpu", "operator": "Equal", "value": "yes" }],
        "imagePullSecrets": [{ "name": "registry" }],
        "securityContext": { "sysctls": [{ "name": "kernel.shm", "value": "1" }] },
        "dnsConfig": { "options": [{ "name": "ndots", "value": "2" }], "searches": ["a.local"] },
        "initContainers": [{ "name": "init", "image": "init:1", "args": ["--password", "x"] }],
        "containers": [{
            "name": "main", "image": "web:1", "workingDir": "/srv",
            "command": ["sh", "-c", "run"], "args": ["--token", "x"],
            "env": [
                { "name": "PASSWORD", "value": "x" },
                { "name": "FROM", "valueFrom": { "secretKeyRef": { "name": "db", "key": "p" } } },
            ],
            "envFrom": [{ "configMapRef": { "name": "settings" } }],
            "livenessProbe": { "exec": { "command": ["check", "x"] } },
            "readinessProbe": { "httpGet": {
                "path": "/ready", "port": "http",
                "httpHeaders": [{ "name": "Authorization", "value": "x" }],
            }},
            "lifecycle": { "preStop": { "exec": { "command": ["stop", "x"] } } },
            "ports": [{ "name": "http", "containerPort": 80, "protocol": "TCP" }],
            "resources": { "limits": { "memory": "1Gi" } },
            "volumeMounts": [{ "name": "data", "mountPath": "/data" }],
            "terminationMessagePath": "/dev/log",
        }],
        "volumes": [
            { "name": "data", "persistentVolumeClaim": { "claimName": "data" } },
            { "name": "csi", "csi": { "driver": "d", "volumeAttributes": { "a": "b" } } },
            { "name": "scratch", "ephemeral": { "volumeClaimTemplate": {
                "metadata": { "annotations": { "copy": "x" } },
                "spec": { "storageClassName": "fast" },
            }}},
        ],
    })
}

/// A workload of one pod template.
fn workload() -> Value {
    json!({
        "replicas": 2,
        "selector": { "matchLabels": { "app": "web" } },
        "template": {
            "metadata": { "labels": { "app": "web" }, "annotations": { "copy": "x" } },
            "spec": pod_spec(),
        },
    })
}

/// The fields of `kind` beside its metadata and its conditions.
fn fields(kind: &str) -> Value {
    let hop = json!([{ "ip": "10.0.0.1", "hostname": "a", "targetRef": { "name": "p" } }]);
    let peer = json!([{ "podSelector": { "matchLabels": { "app": "b" } } }]);
    match kind {
        "Pod" => json!({ "spec": pod_spec(), "status": {
            "phase": "Running", "message": "m", "podIP": "10.0.0.1",
            "containerStatuses": [{
                "name": "main", "restartCount": 2,
                "state": { "terminated": { "reason": "Error", "exitCode": 1, "message": "m" } },
                "lastState": { "terminated": { "reason": "Error", "message": "m" } },
            }],
        }}),
        "Service" => json!({ "spec": {
            "type": "ExternalName", "externalName": "a.example", "clusterIP": "10.0.0.1",
            "selector": { "app": "web" }, "ports": [{ "name": "http", "targetPort": "http" }],
        }}),
        "Endpoints" => json!({ "subsets": [{ "addresses": hop, "ports": [{ "name": "http" }] }] }),
        "ConfigMap" => json!({ "data": { "k": "x" }, "binaryData": { "b": "eA==" } }),
        "Secret" => {
            json!({ "type": "Opaque", "data": { "k": "eA==" }, "stringData": { "s": "x" } })
        }
        "Event" => json!({
            "reason": "Failed", "message": "m", "type": "Warning", "note": "m", "action": "a",
            "involvedObject": {
                "kind": "Pod", "name": "p", "namespace": "web", "fieldPath": "spec",
                "uid": "u", "apiVersion": "v1",
            },
            "related": { "kind": "Node", "name": "n1" },
            "source": { "component": "kubelet", "host": "n1" },
            "reportingController": "kubelet", "reportingInstance": "n1",
            "count": 3,
            "firstTimestamp": "2026-01-01T00:00:00Z", "lastTimestamp": "2026-01-01T00:01:00Z",
        }),
        "Node" => json!({
            "spec": { "providerID": "p", "taints": [{ "key": "gpu", "value": "yes" }] },
            "status": {
                "images": [{ "names": ["web:1"] }], "nodeInfo": { "osImage": "linux" },
                "addresses": [{ "type": "Hostname", "address": "n1" }],
            },
        }),
        "Namespace" => json!({ "spec": { "finalizers": ["kubernetes"] } }),
        "PersistentVolumeClaim" => json!({ "spec": {
            "storageClassName": "fast", "volumeName": "pv", "accessModes": ["ReadWriteOnce"],
            "resources": { "requests": { "storage": "1Gi" } },
        }}),
        "PersistentVolume" => json!({ "spec": {
            "hostPath": { "path": "/data" }, "mountOptions": ["ro"],
            "csi": { "driver": "d", "volumeHandle": "h", "volumeAttributes": { "a": "b" } },
        }}),
        "ServiceAccount" => {
            json!({ "secrets": [{ "name": "t" }], "imagePullSecrets": [{ "name": "r" }] })
        }
        "ResourceQuota" => json!({ "spec": { "hard": { "pods": "4" }, "scopes": ["BestEffort"] } }),
        "LimitRange" => {
            json!({ "spec": { "limits": [{ "type": "Container", "max": { "cpu": "1" } }] } })
        }
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => {
            json!({ "spec": workload() })
        }
        "CronJob" => json!({ "spec": {
            "schedule": "0 0 * * *", "timeZone": "Etc/UTC",
            "jobTemplate": { "metadata": { "annotations": { "c": "x" } }, "spec": workload() },
        }}),
        "HorizontalPodAutoscaler" => json!({ "spec": {
            "scaleTargetRef": { "kind": "Deployment", "name": "web" },
            "metrics": [{ "type": "External", "external": {
                "metric": { "name": "q", "selector": { "matchLabels": { "q": "a" } } },
                "target": { "type": "Value", "value": "30" },
            }}],
        }}),
        "PodDisruptionBudget" => json!({ "spec": {
            "minAvailable": "50%", "selector": { "matchLabels": { "app": "web" } },
        }}),
        "Ingress" => json!({ "spec": {
            "ingressClassName": "nginx", "tls": [{ "hosts": ["a.example"], "secretName": "tls" }],
            "rules": [{ "host": "a.example", "http": { "paths": [{
                "path": "/", "pathType": "Prefix",
                "backend": { "service": { "name": "web", "port": { "name": "http" } } },
            }]}}],
        }}),
        "NetworkPolicy" => json!({ "spec": {
            "policyTypes": ["Egress"],
            "egress": [{ "to": peer, "ports": [{ "protocol": "TCP", "port": "http" }] }],
            "ingress": [{ "from": [{ "ipBlock": { "cidr": "10.0.0.0/8", "except": ["10.1.0.0/16"] } }] }],
        }}),
        "ControllerRevision" => json!({ "revision": 3, "data": { "spec": pod_spec() } }),
        unknown => panic!("{unknown} is served: write a full object of it here"),
    }
}

/// A full object of `kind`.
fn object(kind: &str) -> Value {
    let mut object = fields(kind);
    object["apiVersion"] = "v1".into();
    object["kind"] = kind.into();
    object["metadata"] = json!({
        "name": "a", "generateName": "a-", "namespace": "web", "uid": "u", "resourceVersion": "7",
        "creationTimestamp": "2026-01-01T00:00:00Z",
        "labels": { "app": "web" }, "annotations": { "team": "web" }, "finalizers": ["f"],
        "ownerReferences": [{ "kind": "ReplicaSet", "name": "r", "uid": "u", "controller": true }],
        "managedFields": [{ "manager": "m", "fieldsV1": { "f:data": "x" } }],
    });
    if !matches!(kind, "Secret" | "ConfigMap" | "Event") {
        object["status"]["conditions"] =
            json!([{ "type": "Ready", "status": "True", "reason": "R", "message": "m" }]);
    }
    object
}

/// The JSON pointer of every string in `value`, and of every object.
fn places(value: &Value, at: &str, strings: &mut Vec<String>, objects: &mut Vec<String>) {
    match value {
        Value::String(_) => strings.push(at.to_owned()),
        Value::Object(map) => {
            objects.push(at.to_owned());
            for (key, value) in map {
                let key = key.replace('~', "~0").replace('/', "~1");
                places(value, &format!("{at}/{key}"), strings, objects);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                places(value, &format!("{at}/{index}"), strings, objects);
            }
        }
        _ => {}
    }
}

/// Whether the text at `at` is free: written by whoever wrote the object, in
/// any form, so that no shape could tell a value in it.
fn is_free_text(at: &str) -> bool {
    let steps: Vec<&str> = at.split('/').collect();
    let within = [
        "annotations",
        "command",
        "args",
        "env",
        "managedFields",
        "httpHeaders",
        "data",
        "stringData",
        "binaryData",
        "volumeAttributes",
        "exec",
        "sysctls",
        "dnsConfig",
    ];
    let last = [
        "message",
        "note",
        "path",
        "workingDir",
        "terminationMessagePath",
        "mountPath",
    ];
    steps.iter().any(|step| within.contains(step))
        || steps.last().is_some_and(|step| last.contains(step))
}

fn served() -> impl Iterator<Item = &'static str> {
    SERVED.iter().map(|resource| resource.kind)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(8))]

    /// A key nobody listed, planted in every object of every kind, and the
    /// value in every free text: neither comes back.
    #[test]
    fn nothing_off_the_allowlist_is_shown(secret in "[A-Za-z0-9]{20,40}") {
        for kind in served() {
            let object = object(kind);
            let (mut strings, mut objects) = (Vec::new(), Vec::new());
            places(&object, "", &mut strings, &mut objects);
            prop_assert!(strings.len() > 10, "{kind}: {strings:?}");
            // A map of labels or quantities shows each of its entries.
            let maps = ["labels", "matchLabels", "selector", "requests", "limits", "capacity",
                        "allocatable", "hard", "used", "max", "min", "default", "defaultRequest"];
            let listed = |at: &String| at.rsplit('/').next().is_some_and(|last| maps.contains(&last));
            for at in objects.iter().filter(|at| !listed(at)) {
                let mut planted = object.clone();
                planted.pointer_mut(at).unwrap()["planted"] = secret.clone().into();
                let shown = scrub(kind, planted).to_string();
                prop_assert!(!shown.contains(&secret), "{kind} {at}");
            }
            for at in strings.into_iter().filter(|at| is_free_text(at)) {
                let mut planted = object.clone();
                *planted.pointer_mut(&at).unwrap() = secret.clone().into();
                let shown = scrub(kind, planted).to_string();
                prop_assert!(!shown.contains(&secret), "{kind} {at}");
            }
        }
    }
}

/// Every kind served has a shape, and shows its name and labels.
#[test]
fn every_kind_served_is_named_and_labelled() {
    // An event shows what happened to what, and nothing of its own: below.
    for kind in served().filter(|kind| *kind != "Event") {
        let shown = scrub(kind, object(kind));
        assert_eq!(shown["kind"], kind);
        assert_eq!(shown["metadata"]["name"], "a", "{kind}");
        assert_eq!(
            shown["metadata"]["annotation_keys"],
            json!(["team"]),
            "{kind}"
        );
        let labels = &shown["metadata"];
        assert!(
            labels["labels"] == json!({ "app": "web" }) || labels["label_keys"] == json!(["app"]),
            "{kind}: {shown}"
        );
    }
}

/// What names, counts and states an object is there to be read.
#[test]
fn what_names_counts_and_states_an_object_is_shown() {
    let pod = scrub("Pod", object("Pod"));
    let container = &pod["spec"]["containers"][0];
    assert_eq!(
        (&container["name"], &container["image"]),
        (&json!("main"), &json!("web:1"))
    );
    assert_eq!(container["ports"][0]["containerPort"], 80);
    assert_eq!(container["resources"]["limits"]["memory"], "1Gi");
    assert_eq!(container["readinessProbe"]["httpGet"]["port"], "http");
    assert_eq!(container["livenessProbe"]["exec"], json!({}));
    let volumes = &pod["spec"]["volumes"];
    assert_eq!(
        volumes[0]["persistentVolumeClaim"],
        json!({ "claimName": "data" })
    );
    assert_eq!(volumes[2], json!({ "name": "scratch", "ephemeral": {} }));
    let status = &pod["status"];
    assert_eq!(status["phase"], "Running");
    assert_eq!(
        status["conditions"],
        json!([{ "type": "Ready", "status": "True", "reason": "R" }])
    );
    let state = &status["containerStatuses"][0];
    assert_eq!(state["restartCount"], 2);
    assert_eq!(
        state["state"]["terminated"],
        json!({ "reason": "Error", "exitCode": 1 })
    );
    let owner = &pod["metadata"]["ownerReferences"][0];
    assert_eq!(
        (&owner["kind"], &owner["name"]),
        (&json!("ReplicaSet"), &json!("r"))
    );
    let deployment = scrub("Deployment", object("Deployment"));
    assert_eq!(deployment["spec"]["replicas"], 2);
    assert_eq!(deployment["spec"]["selector"]["matchLabels"]["app"], "web");
}

/// One line is enough to hold a connection string.
#[test]
fn a_termination_message_is_never_shown() {
    let url = "postgres://app:hunter2@db:5432/app";
    let mut pod = object("Pod");
    let status = &mut pod["status"]["containerStatuses"][0];
    status["state"]["terminated"]["message"] = url.into();
    status["lastState"]["terminated"]["message"] = url.into();
    let shown = scrub("Pod", pod);
    assert!(!shown.to_string().contains("hunter2"), "{shown}");
    assert_eq!(
        shown["status"]["containerStatuses"][0]["lastState"]["terminated"]["reason"],
        "Error"
    );
}

#[test]
fn a_probe_shows_its_port_and_not_its_path() {
    let mut pod = object("Pod");
    let probe = &mut pod["spec"]["containers"][0]["readinessProbe"]["httpGet"];
    probe["path"] = "/ready?token=hunter2".into();
    let shown = scrub("Pod", pod);
    assert!(!shown.to_string().contains("hunter2"), "{shown}");
    let probe = &shown["spec"]["containers"][0]["readinessProbe"]["httpGet"];
    assert_eq!(probe, &json!({ "port": "http" }));
}

/// Whatever the spelling: a tag, a flow mapping, one line.
#[test]
fn a_condition_message_is_never_shown() {
    let mut deployment = object("Deployment");
    deployment["status"]["conditions"][0]["message"] =
        "!!map {kind: Secret, stringData: {password: hunter2}}".into();
    let shown = scrub("Deployment", deployment);
    assert!(!shown.to_string().contains("hunter2"), "{shown}");
    assert_eq!(shown["status"]["conditions"][0]["reason"], "R");
}

#[test]
fn a_controller_revision_shows_its_number_alone() {
    assert!(SERVED.iter().any(|r| r.plural == "controllerrevisions"));
    let shown = scrub("ControllerRevision", object("ControllerRevision"));
    assert_eq!(shown["revision"], 3);
    assert!(shown.get("data").is_none(), "{shown}");
}

#[test]
fn a_secret_and_a_config_map_answer_their_key_names_only() {
    assert_eq!(
        scrub("Secret", object("Secret")),
        json!({
            "kind": "Secret",
            "metadata": {
                "name": "a", "namespace": "web", "creationTimestamp": "2026-01-01T00:00:00Z",
                "label_keys": ["app"], "annotation_keys": ["team"],
            },
            "type": "Opaque",
            "data_keys": ["k"],
        })
    );
    let map = scrub("ConfigMap", object("ConfigMap"));
    assert_eq!(map["data_keys"], json!(["k"]));
    assert_eq!(map["binary_data_keys"], json!(["b"]));
}

/// The kind is the one that was asked for: an object that calls itself
/// something else, or a list's item without one, is what was read.
#[test]
fn a_secret_that_lies_about_its_kind_is_still_one() {
    for kind in [json!("Pod"), json!("List"), Value::Null] {
        let mut lying = object("Secret");
        lying["kind"] = kind;
        lying["spec"] = json!({ "containers": [{ "image": "v4lue" }] });
        let shown = scrub("Secret", lying);
        assert_eq!(shown["data_keys"], json!(["k"]));
        assert!(!shown.to_string().contains("v4lue"), "{shown}");
    }
    // Nor does a field the view shows carry more than a value.
    let odd = json!({ "metadata": { "name": { "x": "v4lue" } }, "type": ["v4lue"], "data": {} });
    assert!(!scrub("ConfigMap", odd).to_string().contains("v4lue"));
}

/// A kind without a shape shows that it is one, and nothing of it.
#[test]
fn a_kind_without_a_shape_shows_nothing() {
    assert_eq!(scrub("Widget", object("Pod")), json!({ "kind": "Widget" }));
}

/// A kubelet event can quote a probe's output, and a probe can print a
/// password no pattern knows: an event shows its type, reason, object, count
/// and times, never its message or note.
#[test]
fn an_event_message_is_never_shown() {
    for text in [
        "Back-off restarting failed container",
        "Readiness probe failed: s3cr3t-opaque-value",
    ] {
        let mut event = object("Event");
        event["message"] = text.into();
        event["note"] = text.into();
        let shown = scrub("Event", event);
        assert!(
            shown.get("message").is_none() && shown.get("note").is_none(),
            "{shown}"
        );
        assert_eq!(shown["reason"], "Failed", "{shown}");
    }
}

/// Anyone with `create` on events can write any `reason`: a reason a
/// Kubernetes component does not use comes back as `other`.
#[test]
fn an_event_reason_is_a_known_one_or_other() {
    for (stored, shown) in [
        ("BackOff", "BackOff"),
        ("FailedScheduling", "FailedScheduling"),
        ("ScalingReplicaSet", "ScalingReplicaSet"),
        (
            "FailedToRetrieveImagePullSecret",
            "FailedToRetrieveImagePullSecret",
        ),
        ("canary-reason-s3cr3t", "other"),
    ] {
        let mut event = object("Event");
        event["reason"] = stored.into();
        let shown_event = scrub("Event", event);
        assert_eq!(shown_event["reason"], shown, "{stored}");
        assert!(!shown_event.to_string().contains("s3cr3t"), "{shown_event}");
    }
}

/// An event is the reason, the type and the object it is about, and how often
/// and when: nothing else, whoever wrote it.
#[test]
fn an_event_shows_what_happened_to_what_and_nothing_else() {
    assert_eq!(
        scrub("Event", object("Event")),
        json!({
            "kind": "Event",
            "reason": "Failed", "type": "Warning",
            "metadata": { "creationTimestamp": "2026-01-01T00:00:00Z" },
            "involvedObject": { "kind": "Pod" },
            "count": 3,
            "firstTimestamp": "2026-01-01T00:00:00Z", "lastTimestamp": "2026-01-01T00:01:00Z",
        })
    );
}

/// Every string field of an event a producer chooses freely, with a canary
/// in it: none comes back, and a type or a kind nobody defined is `other`.
#[test]
fn no_free_string_of_an_event_is_shown() {
    let canary = "canary-s3cr3t";
    for at in [
        "/source/component",
        "/source/host",
        "/reportingController",
        "/reportingInstance",
        "/action",
        "/related/name",
        "/involvedObject/fieldPath",
        "/involvedObject/apiVersion",
        "/involvedObject/uid",
        "/involvedObject/name",
        "/involvedObject/namespace",
        "/metadata/name",
        "/metadata/labels/app",
        "/metadata/annotations/team",
        "/type",
        "/involvedObject/kind",
    ] {
        let mut event = object("Event");
        *event.pointer_mut(at).unwrap() = canary.into();
        let shown = scrub("Event", event);
        assert!(!shown.to_string().contains("s3cr3t"), "{at}: {shown}");
    }
    let mut event = object("Event");
    event["type"] = "Critical".into();
    event["involvedObject"]["kind"] = "Widget".into();
    let shown = scrub("Event", event);
    assert_eq!(
        (&shown["type"], &shown["involvedObject"]["kind"]),
        (&json!("other"), &json!("other"))
    );
}

/// A Secret's type names a built-in kind of Secret, or it is somebody's own
/// word, which could be anything.
#[test]
fn a_secret_type_is_a_built_in_one_or_custom() {
    for (stored, shown) in [
        ("Opaque", "Opaque"),
        ("kubernetes.io/tls", "kubernetes.io/tls"),
        (
            "kubernetes.io/service-account-token",
            "kubernetes.io/service-account-token",
        ),
        (
            "bootstrap.kubernetes.io/token",
            "bootstrap.kubernetes.io/token",
        ),
        ("example.com/db", "custom"),
        ("!!map {password: hunter2}", "custom"),
    ] {
        let mut secret = object("Secret");
        secret["type"] = stored.into();
        assert_eq!(scrub("Secret", secret)["type"], shown, "{stored}");
    }
}
