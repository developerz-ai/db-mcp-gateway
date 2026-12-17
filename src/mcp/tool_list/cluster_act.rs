//! The tools a `cluster_act` or a `mint` grant adds.

use serde_json::{Value, json};

use super::REASON_DESCRIPTION;
use super::cluster::schema;
use crate::mcp::protocol::{
    JOB_RUN_TOOL, K8S_RESTART_TOOL, MINT_KUBE_TOKEN_TOOL, MINT_SECRET_TOOL, Tool, ToolAnnotations,
};

const ACT_REASON: &str = "Why; always required, kept in the audit log.";

pub(super) fn tools() -> Vec<Tool> {
    vec![k8s_restart(), job_run(), mint_kube_token(), mint_secret()]
}

fn k8s_restart() -> Tool {
    act(
        K8S_RESTART_TOOL,
        "Restart a Deployment",
        "Rolling restart of a Deployment; its own strategy replaces the pods. Refused \
         unsafe_operation where that would replace no pod (paused, no replicas, being deleted), \
         where its pods mount a PersistentVolumeClaim, or while pods of an earlier template \
         still run. Follow it with rollout_status.",
        &["namespace", "name", "reason"],
        json!({
            "namespace": { "type": "string" },
            "name": { "type": "string" },
            "dry_run": dry_run()
        }),
    )
}

fn job_run() -> Tool {
    act(
        JOB_RUN_TOOL,
        "Run a CronJob now",
        "Start one Job from a CronJob the operator listed, with its own template. The Job's \
         name is chosen before the create and is in the answer, failed or not.",
        &["namespace", "cronjob", "reason"],
        json!({
            "namespace": { "type": "string" },
            "cronjob": { "type": "string" },
            "dry_run": dry_run()
        }),
    )
}

fn mint_kube_token() -> Tool {
    mint(
        MINT_KUBE_TOKEN_TOOL,
        "Mint a cluster token",
        "A token for a service account the operator listed, 10 to 15 minutes. Shown once; it \
         ends by itself at `expires_at` and cannot be ended sooner.",
        &["namespace", "service_account"],
        json!({
            "namespace": { "type": "string" },
            "service_account": { "type": "string" },
            "ttl_seconds": { "type": "integer", "minimum": 600, "maximum": 900, "default": 600 }
        }),
    )
}

fn mint_secret() -> Tool {
    mint(
        MINT_SECRET_TOOL,
        "Mint a secret value",
        "Write a new random value (64 hex characters) into a key of a Secret, creating the \
         Secret if needed. Answers a fingerprint, never the value. A key that exists is \
         refused conflict; so is a value the cluster stored changed (write: applied).",
        &["namespace", "secret", "key"],
        json!({
            "namespace": { "type": "string" },
            "secret": { "type": "string" },
            "key": { "type": "string" }
        }),
    )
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
        input_schema: schema(required, properties, ACT_REASON),
        annotations: ToolAnnotations::mutating(true),
    }
}

fn mint(
    name: &'static str,
    title: &'static str,
    description: &str,
    required: &[&str],
    properties: Value,
) -> Tool {
    Tool {
        name,
        title,
        description: format!("{description} Needs mint and the x-dbmcp-run-id header."),
        input_schema: schema(required, properties, REASON_DESCRIPTION),
        annotations: ToolAnnotations::mutating(false),
    }
}
