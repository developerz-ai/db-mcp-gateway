//! The tools a `cluster_read` grant adds.

use serde_json::{Value, json};

use super::REASON_DESCRIPTION;
use crate::exec::k8s::resource::SERVED;
use crate::mcp::protocol::{
    K8S_EVENTS_TOOL, K8S_GET_TOOL, K8S_LOGS_TOOL, K8S_TOP_TOOL, LOGS_QUERY_TOOL,
    METRICS_QUERY_TOOL, ROLLOUT_STATUS_TOOL, Tool, ToolAnnotations,
};

pub(super) const NAMESPACE: &str =
    "One namespace your grant covers: see `capabilities` in list_servers.";
/// Of the tools that take `matchers`.
const NAMESPACE_OR_MATCHER: &str = "One namespace your grant covers: see `capabilities` in \
                                    list_servers. Leave it out only if `matchers` names it, \
                                    with label `namespace` and a plain `=`.";
const NAMESPACE_OR_ALL: &str = "One namespace your grant covers: see `capabilities` in \
                                list_servers. Without it the call spans the cluster, which \
                                needs a cluster_wide grant.";

/// What a `query` replaces and needs, around the name of its backend.
const FREE_QUERY: &str = "instead of `namespace` and its parts; needs a cluster_wide grant and a";
const OWN_BACKEND: &str = "this cluster does not share with others.";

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
        meta: None,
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
    let served: Vec<&str> = SERVED.iter().map(|resource| resource.plural).collect();
    read(
        K8S_GET_TOOL,
        "Get Kubernetes objects",
        "One object by name, or a list, cut down to the fields its kind names: names, labels, \
         annotation keys, owners, images, ports, resources, volume names and types, counts, \
         phases, and condition type, status and reason. No free text: no message, command, \
         env value or path. A Secret and a ConfigMap answer their key names, never a value; \
         a Secret is read by `name` only, never listed. A list with more to it answers \
         `continue`. Needs cluster_read.",
        &["resource"],
        json!({
            "resource":  { "type": "string", "enum": served },
            "namespace": { "type": "string", "description": NAMESPACE_OR_ALL },
            "name":      { "type": "string" },
            "label_selector": { "type": "string", "description": "Of a list, not with `name`." },
            "field_selector": { "type": "string", "description": "Of a list, not with `name`." },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 500, "default": 100 },
            "continue":  { "type": "string",
                           "description": "The last answer's `continue`, with the same arguments." }
        }),
    )
}

fn k8s_logs() -> Tool {
    read(
        K8S_LOGS_TOOL,
        "Container logs",
        "The tail of one container's log, with timestamps, up to 256 KiB: the last line written \
         is always there (one of over 4 MiB may be refused), and `truncated_by` says what left \
         older ones out. `previous` reads the instance before the last restart. Needs \
         cluster_read on the namespace.",
        &["namespace", "pod"],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE },
            "pod":       { "type": "string" },
            "container": { "type": "string" },
            "tail_lines": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 200,
                            "description": "Counted as `kubectl logs --tail` does: a line of over \
                                            16 KiB is several, so a few may start inside one." },
            "since_seconds": { "type": "integer", "minimum": 1 },
            "previous":  { "type": "boolean", "default": false }
        }),
    )
}

fn k8s_events() -> Tool {
    read(
        K8S_EVENTS_TOOL,
        "Kubernetes events",
        "Recent events, newest first: type, reason, object kind and count, never the message \
         or the object's name. \
         `scan_complete: false` means there were too many to read all, so newer ones may be \
         missing. Needs cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE_OR_ALL },
            "object":    { "type": "string",
                           "description": "Only events about this object: its bare name, web-1, \
                                           not pod/web-1." },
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
        "Whether a Deployment finished rolling out: desired, updated and available pod counts, \
         conditions, and `complete` or `failed` (the controller gave up: progress deadline \
         exceeded), either of which ends a wait. Answers at once, does not wait. Needs \
         cluster_read on the namespace.",
        &["namespace", "name"],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE },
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
        "description": "Label matchers added to the namespace's, e.g. \
                        [{\"label\": \"app\", \"value\": \"web\"}]. Labels are the backend's: \
                        `app_kubernetes_io_name`, not `app.kubernetes.io/name`."
    })
}

/// `tool` in either of its two modes: `query` alone, or a `namespace` and
/// `parts`, of which it needs `required`. Not `oneOf`: some clients refuse one
/// at the top of a schema.
///
/// A matcher may stand for the `namespace`, so one of them is enough here.
/// Whether one of them does is for the gateway to judge: saying it takes
/// `contains`, which fewer clients know.
fn either_mode(mut tool: Tool, required: &[&str], parts: &[&str]) -> Tool {
    let excluded: Value = std::iter::once(&"namespace")
        .chain(parts)
        .map(|name| (name.to_string(), json!(false)))
        .collect();
    let mut by_parts = json!({
        "if": { "required": ["matchers"], "properties": { "matchers": { "minItems": 1 } } },
        "else": { "required": ["namespace"] }
    });
    if !required.is_empty() {
        by_parts["required"] = json!(required);
    }
    tool.input_schema["if"] = json!({ "required": ["query"] });
    tool.input_schema["then"] = json!({ "properties": excluded });
    tool.input_schema["else"] = by_parts;
    tool
}

fn logs_query() -> Tool {
    let tool = read(
        LOGS_QUERY_TOOL,
        "Query logs (Loki)",
        "Log lines of a namespace, newest first: `matchers` pick the streams, `contains` and \
         `excludes` filter the lines. Range at most 24 h. Needs cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE_OR_MATCHER },
            "matchers":  matchers(),
            "contains":  { "type": "array", "items": { "type": "string" },
                           "description": "Keep lines holding every one of these texts (plain \
                                           text, no regular expression)." },
            "excludes":  { "type": "array", "items": { "type": "string" },
                           "description": "Drop lines holding any of these texts." },
            "query":     { "type": "string",
                           "description": format!("Free LogQL {FREE_QUERY} Loki {OWN_BACKEND}") },
            "since_seconds": { "type": "integer", "minimum": 1, "maximum": 86400, "default": 3600,
                               "description": "Range back from now; at most 24 h." },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 5000, "default": 100 }
        }),
    );
    either_mode(tool, &[], &["matchers", "contains", "excludes"])
}

fn metrics_query() -> Tool {
    let tool = read(
        METRICS_QUERY_TOOL,
        "Query metrics (Prometheus)",
        "One metric of a namespace, now or over `since_seconds`. Pass the parts, the gateway \
         writes `aggregate by (by) (function(metric{matchers}[window_seconds]))`. Range at \
         most 7 days, 500 points a series. Needs cluster_read.",
        &[],
        json!({
            "namespace": { "type": "string", "description": NAMESPACE_OR_MATCHER },
            "metric":    { "type": "string",
                           "description": "One bare name, e.g. \
                                           container_memory_working_set_bytes, never an \
                                           expression: rate(...) is `function`, {...} is \
                                           `matchers`." },
            "matchers":  matchers(),
            "function":  { "type": "string",
                           "enum": ["rate", "increase", "avg_over_time", "max_over_time",
                                    "min_over_time"] },
            // No `default` for this and the step: a client may send one along,
            // and each is refused without its partner.
            "window_seconds": { "type": "integer", "minimum": 1, "maximum": 86400,
                                "description": "Needs `function`, which looks back over it; \
                                                300 when left out." },
            "aggregate": { "type": "string", "enum": ["sum", "avg", "max", "min", "count"] },
            "by":        { "type": "array", "items": { "type": "string" },
                           "description": "Labels to group by; needs `aggregate`." },
            "query":     { "type": "string",
                           "description": format!("Free PromQL {FREE_QUERY} Prometheus {OWN_BACKEND}") },
            "since_seconds": { "type": "integer", "minimum": 1, "maximum": 604800 },
            "step_seconds":  { "type": "integer", "minimum": 1,
                               "description": "Needs `since_seconds`: between the points of \
                                               that range; 60 when left out. Raised where that \
                                               makes more than 500 points." },
            "limit":     { "type": "integer", "minimum": 1, "maximum": 1000, "default": 100,
                           "description": "Series returned." }
        }),
    );
    let parts = [
        "metric",
        "matchers",
        "function",
        "window_seconds",
        "aggregate",
        "by",
    ];
    either_mode(tool, &["metric"], &parts)
}
