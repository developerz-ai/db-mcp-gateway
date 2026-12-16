//! The tools a `cluster_read` grant adds.

use serde_json::{Value, json};

use super::REASON_DESCRIPTION;
use crate::mcp::protocol::{
    K8S_EVENTS_TOOL, K8S_GET_TOOL, K8S_LOGS_TOOL, K8S_TOP_TOOL, LOGS_QUERY_TOOL,
    METRICS_QUERY_TOOL, ROLLOUT_STATUS_TOOL, Tool, ToolAnnotations,
};

const NAMESPACE_OR_ALL: &str = "Omit to span the cluster; that needs a cluster_wide grant.";

pub(super) fn tools() -> Vec<Tool> {
    vec![
        k8s_get(),
        k8s_logs(),
        k8s_events(),
        k8s_top(),
        rollout_status(),
        logs_query(),
        metrics_query(),
    ]
}

/// A read tool whose arguments are `properties` plus `server` and `reason`.
fn read(
    name: &'static str,
    title: &'static str,
    description: &str,
    required: &[&str],
    properties: Value,
) -> Tool {
    Tool {
        name,
        title,
        description: description.to_owned(),
        input_schema: schema(required, properties, REASON_DESCRIPTION),
        annotations: ToolAnnotations::read_only(),
    }
}

/// An object schema: `server` first, `reason` last.
pub(super) fn schema(required: &[&str], mut properties: Value, reason: &str) -> Value {
    let mut all = json!({
        "server": { "type": "string", "description": "Logical server name from list_servers." }
    });
    if let (Some(all), Some(own)) = (all.as_object_mut(), properties.as_object_mut()) {
        all.append(own);
        all.insert(
            "reason".into(),
            json!({ "type": "string", "description": reason }),
        );
    }
    let required: Vec<&str> = std::iter::once("server")
        .chain(required.iter().copied())
        .collect();
    json!({
        "type": "object",
        "properties": all,
        "required": required,
        "additionalProperties": false
    })
}

fn k8s_get() -> Tool {
    read(
        K8S_GET_TOOL,
        "Get Kubernetes objects",
        "One object by name, or a list. `resource` is the plural (`pods`, `deployments`); \
         give `api_version` for anything outside the common kinds. A Secret answers its key \
         names, never a value. Needs cluster_read.",
        &["resource"],
        json!({
            "resource":  { "type": "string" },
            "api_version": { "type": "string", "description": "`v1` or `group/version`." },
            "namespace": { "type": "string", "description": NAMESPACE_OR_ALL },
            "name":      { "type": "string" },
            "label_selector": { "type": "string" },
            "field_selector": { "type": "string" },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 }
        }),
    )
}

fn k8s_logs() -> Tool {
    read(
        K8S_LOGS_TOOL,
        "Container logs",
        "The tail of one container's log, with timestamps, up to 256 KiB. `previous` reads \
         the instance before the last restart. Needs cluster_read on the namespace.",
        &["namespace", "pod"],
        json!({
            "namespace": { "type": "string" },
            "pod":       { "type": "string" },
            "container": { "type": "string" },
            "tail_lines": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 200 },
            "since_seconds": { "type": "integer", "minimum": 1 },
            "previous":  { "type": "boolean", "default": false }
        }),
    )
}

fn k8s_events() -> Tool {
    read(
        K8S_EVENTS_TOOL,
        "Kubernetes events",
        "Recent events, newest first: why a pod is not scheduled, pulled or healthy. Needs \
         cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE_OR_ALL },
            "object":    { "type": "string", "description": "Only events about this name." },
            "warnings_only": { "type": "boolean", "default": false },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 }
        }),
    )
}

fn k8s_top() -> Tool {
    read(
        K8S_TOP_TOOL,
        "Resource usage",
        "Current CPU and memory of pods, or of nodes (cluster_wide only). Needs the metrics \
         API in the cluster, and cluster_read.",
        &[],
        json!({
            "resource":  { "type": "string", "enum": ["pods", "nodes"], "default": "pods" },
            "namespace": { "type": "string", "description": NAMESPACE_OR_ALL },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 500 }
        }),
    )
}

fn rollout_status() -> Tool {
    read(
        ROLLOUT_STATUS_TOOL,
        "Rollout status",
        "Whether a workload finished rolling out: desired, updated and available counts, \
         conditions and a `complete` verdict. Answers at once, does not wait. Needs \
         cluster_read on the namespace.",
        &["namespace", "kind", "name"],
        json!({
            "namespace": { "type": "string" },
            "kind":      { "type": "string", "enum": ["deployment", "statefulset", "daemonset"] },
            "name":      { "type": "string" }
        }),
    )
}

fn matchers() -> Value {
    json!({
        "type": "array",
        "maxItems": 20,
        "items": {
            "type": "object",
            "properties": {
                "label": { "type": "string" },
                "op":    { "type": "string", "enum": ["=", "!=", "=~", "!~"], "default": "=" },
                "value": { "type": "string" }
            },
            "required": ["label", "value"],
            "additionalProperties": false
        },
        "description": "Label matchers added to the namespace's."
    })
}

fn logs_query() -> Tool {
    read(
        LOGS_QUERY_TOOL,
        "Query logs (Loki)",
        "Log lines of a namespace, newest first: `matchers` pick the streams, `contains` and \
         `excludes` filter the lines. Free LogQL in `query`, without `namespace`, needs a \
         cluster_wide grant. Range at most 24 h. Needs cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string" },
            "matchers":  matchers(),
            "contains":  { "type": "array", "items": { "type": "string" } },
            "excludes":  { "type": "array", "items": { "type": "string" } },
            "query":     { "type": "string", "description": "LogQL; cluster_wide grants only." },
            "since_seconds": { "type": "integer", "minimum": 1, "maximum": 86400, "default": 3600 },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 5000, "default": 100 }
        }),
    )
}

fn metrics_query() -> Tool {
    read(
        METRICS_QUERY_TOOL,
        "Query metrics (Prometheus)",
        "One metric of a namespace, now or over `since_seconds`: \
         `aggregate by (by) (function(metric{matchers}[window_seconds]))`. Free PromQL in \
         `query`, without `namespace`, needs a cluster_wide grant. Range at most 7 days. Needs \
         cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string" },
            "metric":    { "type": "string" },
            "matchers":  matchers(),
            "function":  { "type": "string",
                           "enum": ["rate", "increase", "avg_over_time", "max_over_time",
                                    "min_over_time"] },
            "window_seconds": { "type": "integer", "minimum": 1, "maximum": 86400, "default": 300 },
            "aggregate": { "type": "string", "enum": ["sum", "avg", "max", "min", "count"] },
            "by":        { "type": "array", "items": { "type": "string" } },
            "query":     { "type": "string", "description": "PromQL; cluster_wide grants only." },
            "since_seconds": { "type": "integer", "minimum": 1, "maximum": 604800 },
            "step_seconds":  { "type": "integer", "minimum": 1, "default": 60 },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100,
                           "description": "Series returned." }
        }),
    )
}
