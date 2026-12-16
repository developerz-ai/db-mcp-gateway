//! The tools a `cluster_act` grant adds.

use serde_json::{Value, json};

use super::cluster::schema;
use crate::mcp::protocol::{
    ARGOCD_SYNC_TOOL, JOB_RUN_TOOL, K8S_DELETE_POD_TOOL, K8S_EXEC_TOOL, K8S_RESTART_TOOL,
    K8S_SCALE_TOOL, Tool, ToolAnnotations,
};

const REASON: &str = "Why; always required, kept in the audit log.";

pub(super) fn tools() -> Vec<Tool> {
    vec![
        act(
            K8S_RESTART_TOOL,
            "Restart a workload",
            "Rolling restart of a workload; its own strategy replaces the pods. Follow it with \
             rollout_status.",
            &["namespace", "kind", "name", "reason"],
            json!({
                "namespace": { "type": "string" },
                "kind": { "type": "string", "enum": ["deployment", "statefulset", "daemonset"] },
                "name": { "type": "string" },
                "dry_run": dry_run()
            }),
        ),
        act(
            K8S_SCALE_TOOL,
            "Scale a workload",
            "Set the replica count (0 to 100). Refused unsafe_operation where fewer replicas \
             would delete a PersistentVolumeClaim.",
            &["namespace", "kind", "name", "replicas", "reason"],
            json!({
                "namespace": { "type": "string" },
                "kind": { "type": "string", "enum": ["deployment", "statefulset"] },
                "name": { "type": "string" },
                "replicas": { "type": "integer", "minimum": 0, "maximum": 100 },
                "dry_run": dry_run()
            }),
        ),
        act(
            K8S_DELETE_POD_TOOL,
            "Delete a pod",
            "Delete one pod its controller will replace. A pod without a controller is refused \
             unsafe_operation.",
            &["namespace", "pod", "reason"],
            json!({
                "namespace": { "type": "string" },
                "pod": { "type": "string" },
                "dry_run": dry_run()
            }),
        ),
        act(
            ARGOCD_SYNC_TOOL,
            "Sync an Argo CD application",
            "Apply what the Application already tracks in git: no other revision, and no prune, \
             replace or force requested. Needs a cluster_wide grant.",
            &["application", "reason"],
            json!({
                "application": { "type": "string" },
                "dry_run": dry_run()
            }),
        ),
        act(
            JOB_RUN_TOOL,
            "Run a CronJob now",
            "Start one Job from a CronJob the operator listed, with its own template.",
            &["namespace", "cronjob", "reason"],
            json!({
                "namespace": { "type": "string" },
                "cronjob": { "type": "string" },
                "dry_run": dry_run()
            }),
        ),
        act(
            K8S_EXEC_TOOL,
            "Run a command in a container",
            "Run one argv the operator allowed for the namespace, stdin closed, output up to \
             256 KiB. No shell unless the argv is one, and no dry run. A command still running \
             at the timeout keeps running in the container.",
            &["namespace", "pod", "command", "reason"],
            json!({
                "namespace": { "type": "string" },
                "pod": { "type": "string" },
                "container": { "type": "string" },
                "command": { "type": "array", "items": { "type": "string" }, "minItems": 1,
                             "maxItems": 64 }
            }),
        ),
    ]
}

fn dry_run() -> Value {
    json!({
        "type": "boolean",
        "default": false,
        "description": "The API validates the change and stores nothing."
    })
}

fn act(
    name: &'static str,
    title: &'static str,
    description: &str,
    required: &[&str],
    properties: Value,
) -> Tool {
    Tool {
        name,
        title,
        description: format!("{description} Needs cluster_act and the x-dbmcp-run-id header."),
        input_schema: schema(required, properties, REASON),
        annotations: ToolAnnotations::mutating(true),
    }
}
