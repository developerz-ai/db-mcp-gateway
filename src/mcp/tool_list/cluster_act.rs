//! The tools a `cluster_act` or a `mint` grant adds.

use serde_json::{Value, json};

use super::REASON_DESCRIPTION;
use super::cluster::{NAMESPACE, schema};
use crate::mcp::protocol::{
    JOB_RUN_TOOL, K8S_RESTART_TOOL, MINT_KUBE_TOKEN_TOOL, MINT_SECRET_TOOL, Tool, ToolAnnotations,
};

const ACT_REASON: &str = "Why; always required, kept in the audit log.";

pub(super) fn tools() -> Vec<Tool> {
    vec![job_run(), k8s_restart(), mint_kube_token(), mint_secret()]
}

fn job_run() -> Tool {
    act(
        JOB_RUN_TOOL,
        "Run a CronJob now",
        "Start one Job from a CronJob the operator listed, with its own template. The Job's \
         name is chosen before the create and is in the answer, failed or not.",
        &["namespace", "cronjob", "reason"],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE },
            "cronjob": { "type": "string" },
            "dry_run": dry_run()
        }),
    )
}

fn k8s_restart() -> Tool {
    act(
        K8S_RESTART_TOOL,
        "Restart a Deployment",
        "Set restartedAt on a Deployment's pod template so its own rolling strategy replaces the \
         pods, as `kubectl rollout restart` does. Refuses unsafe_operation and sends nothing when \
         a volume claim in the namespace would be deleted with a pod (ephemeral or pod-owned \
         claims, including older and adopted pods), when the Deployment is being deleted, paused \
         or scaled to zero, or when it is not a Deployment. The patch carries the judged \
         resourceVersion: a concurrent change answers conflict.",
        &["namespace", "deployment", "reason"],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE },
            "deployment": { "type": "string", "description": "The name of one Deployment in that namespace." },
            "dry_run": {
                "type": "boolean",
                "default": false,
                "description": "Judge safety and write the audit intent, but send no mutation at all: not even a dryRun patch."
            }
        }),
    )
}

fn mint_kube_token() -> Tool {
    mint(
        MINT_KUBE_TOKEN_TOOL,
        "Mint a cluster token",
        "A token for a service account the operator listed, asked for 10 to 15 minutes and \
         usable for at most 16 (900 s plus the API server's 60 s leeway). Shown once; it ends \
         by itself at `expires_at`. The gateway cannot revoke one token; an operator can end \
         every token of the account early by deleting or recreating the service account.",
        &["namespace", "service_account"],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE },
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
            "namespace": { "type": "string", "description": NAMESPACE },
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
        meta: None,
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
        meta: None,
    }
}
