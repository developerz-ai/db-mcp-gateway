//! The tools a `mint` grant adds.

use serde_json::{Value, json};

use super::REASON_DESCRIPTION;
use super::cluster::schema;
use crate::mcp::protocol::{
    MINT_KUBE_TOKEN_TOOL, MINT_SECRET_TOOL, RELEASE_MINTS_TOOL, Tool, ToolAnnotations,
};

pub(super) fn tools() -> Vec<Tool> {
    vec![
        mint(
            MINT_KUBE_TOKEN_TOOL,
            "Mint a cluster token",
            "A token for a service account the operator listed, 10 minutes to 1 hour. Shown \
             once; release_mints ends it sooner. A run holds at most 10 live credentials.",
            &["namespace", "service_account"],
            json!({
                "namespace": { "type": "string" },
                "service_account": { "type": "string" },
                "ttl_seconds": ttl()
            }),
        ),
        mint(
            MINT_SECRET_TOOL,
            "Mint a secret value",
            "Write a new random value (64 hex characters) into a key of a Secret, creating the \
             Secret if needed. Answers a fingerprint, never the value. A key that exists is \
             refused conflict. Not ended by release_mints.",
            &["namespace", "secret", "key"],
            json!({
                "namespace": { "type": "string" },
                "secret": { "type": "string" },
                "key": { "type": "string" }
            }),
        ),
        release_mints(),
    ]
}

fn release_mints() -> Tool {
    Tool {
        name: RELEASE_MINTS_TOOL,
        title: "Release minted tokens",
        description: "End every token minted under this run id, now. Call it when the \
                      run ends. An error means some may still be live. Needs a mint grant and \
                      the x-dbmcp-run-id header."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "reason": { "type": "string", "description": REASON_DESCRIPTION }
            },
            "additionalProperties": false
        }),
        annotations: ToolAnnotations::mutating(true),
    }
}

fn ttl() -> Value {
    json!({ "type": "integer", "minimum": 600, "maximum": 3600, "default": 3600 })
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
