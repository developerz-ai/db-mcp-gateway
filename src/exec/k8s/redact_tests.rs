//! Every place a Secret's or ConfigMap's value could take back to the caller:
//! one full object of each kind served, with the value planted in each string
//! of it in turn.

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
            "containerStatuses": [{ "name": "main", "state": {
                "terminated": { "reason": "Error", "message": "m" },
            }}],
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
            "reason": "Failed", "message": "m", "type": "Warning", "note": "m",
            "involvedObject": { "kind": "Pod", "name": "p", "fieldPath": "spec" },
            "source": { "component": "kubelet", "host": "n1" },
            "lastTimestamp": "2026-01-01T00:00:00Z",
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
        "ReplicationController"
        | "Deployment"
        | "StatefulSet"
        | "DaemonSet"
        | "ReplicaSet"
        | "Job" => json!({ "spec": workload() }),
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

/// The JSON pointer of every string in `value`.
fn strings(value: &Value, at: &str, found: &mut Vec<String>) {
    match value {
        Value::String(_) => found.push(at.to_owned()),
        Value::Object(map) => {
            for (key, value) in map {
                let key = key.replace('~', "~0").replace('/', "~1");
                strings(value, &format!("{at}/{key}"), found);
            }
        }
        Value::Array(items) => {
            for (index, value) in items.iter().enumerate() {
                strings(value, &format!("{at}/{index}"), found);
            }
        }
        _ => {}
    }
}

/// Whether any text at `at` of `kind` is free, so that even one plain word of
/// it is withheld.
fn is_free_text(kind: &str, at: &str) -> bool {
    let steps: Vec<&str> = at.split('/').collect();
    let within = |name: &str| steps.contains(&name);
    let pair = ["env", "httpHeaders", "sysctls", "options"];
    if matches!(kind, "Secret" | "ConfigMap") {
        return !matches!(at, "/type" | "/metadata/name" | "/metadata/namespace")
            && at != "/metadata/creationTimestamp";
    }
    within("annotations")
        || within("command")
        || within("args")
        || within("managedFields")
        || (steps.last() == Some(&"value") && pair.iter().any(|name| within(name)))
}

/// Spellings of an object that holds `secret`.
fn documents(secret: &str) -> Vec<String> {
    let json = json!({ "kind": "Secret", "data": { "password": secret } }).to_string();
    vec![
        // `\u0053` is an S, in JSON and in a quoted YAML scalar.
        json.replace("Secret", "\\u0053ecret"),
        json!({ "kind": "ConfigMap", "data": { "password": secret } }).to_string(),
        format!("  {json}"),
        format!("[{json}]"),
        format!("{{kind: Secret, stringData: {{password: {secret}}}}}"),
        format!("kind: Secret\nstringData:\n  password: {secret}\n"),
        format!("stringData: {{password: {secret}}}\rkind: !!str Secret"),
        format!("kind: ConfigMap\u{2028}data: {{password: {secret}}}"),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    /// Planted as a document in every string of every kind served, and as a
    /// plain word wherever the text is free, the value never comes back.
    #[test]
    fn no_string_of_any_served_kind_carries_a_secret(secret in "[A-Za-z0-9]{20,40}") {
        for kind in SERVED.iter().map(|resource| resource.kind) {
            let object = object(kind);
            let mut places = Vec::new();
            strings(&object, "", &mut places);
            prop_assert!(places.len() > 10, "{kind}: {places:?}");
            for at in places {
                let mut texts = documents(&secret);
                if is_free_text(kind, &at) {
                    texts.push(secret.clone());
                }
                for text in texts {
                    let mut planted = object.clone();
                    *planted.pointer_mut(&at).unwrap() = text.clone().into();
                    let shown = scrub(kind, planted).to_string();
                    prop_assert!(!shown.contains(&secret), "{kind} {at}: {text}");
                }
            }
        }
    }
}

/// What names and describes an object is there to be read.
#[test]
fn what_is_not_free_text_is_shown() {
    for kind in SERVED.iter().map(|resource| resource.kind) {
        if matches!(kind, "Secret" | "ConfigMap") {
            continue;
        }
        let object = object(kind);
        let shown = scrub(kind, object.clone());
        let mut places = Vec::new();
        strings(&object, "", &mut places);
        for at in places {
            let expected = match is_free_text(kind, &at) {
                true if at.contains("/managedFields/") => None,
                true => Some(json!("[withheld]")),
                false => object.pointer(&at).cloned(),
            };
            assert_eq!(shown.pointer(&at).cloned(), expected, "{kind} {at}");
        }
    }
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
            "immutable": null,
            "data_keys": ["k", "s"],
        })
    );
    let map = scrub("ConfigMap", object("ConfigMap"));
    assert_eq!(map["data_keys"], json!(["b", "k"]));
}

/// The kind is the one that was asked for: an object that calls itself
/// something else, or a list's item without one, is what was read.
#[test]
fn a_secret_that_lies_about_its_kind_is_still_one() {
    for kind in [json!("Pod"), json!("List"), Value::Null] {
        let mut lying = object("Secret");
        lying["kind"] = kind;
        assert_eq!(scrub("Secret", lying)["data_keys"], json!(["k", "s"]));
    }
    // Nor does a field the view shows carry more than a name.
    let odd = json!({ "metadata": { "name": { "x": "v4lue" } }, "type": ["v4lue"], "data": {} });
    assert!(!scrub("ConfigMap", odd).to_string().contains("v4lue"));
}
