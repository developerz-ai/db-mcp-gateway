//! `k8s_events`: recent events of a namespace, or of the cluster, newest
//! first, cut down to what an incident needs.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::exec::k8s::name::{ApiVersion, is_object_name};
use crate::exec::k8s::resource::object_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, fit, header};
use super::get::{MAX_ITEMS, list};

const TOOL: &str = crate::mcp::protocol::K8S_EVENTS_TOOL;
const DEFAULT_EVENTS: u32 = 50;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default)]
    namespace: Option<String>,
    /// Only events about the object of this name.
    #[serde(default)]
    object: Option<String>,
    #[serde(default)]
    warnings_only: bool,
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let object = args.object.as_deref().unwrap_or("-");
    let what = format!(
        "events object={object} warnings_only={}",
        args.warnings_only
    );
    let scope = args.namespace.as_deref().unwrap_or(CLUSTER_WIDE_TARGET);
    let header = header(
        ctx,
        TOOL,
        &args.server,
        scope,
        &what,
        args.reason.as_deref(),
    );
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args, scope)).await
}

async fn compute(call: Call<'_>, args: &Arguments, scope: &str) -> Answer {
    let cluster = call.read(&args.server, scope)?;
    if args
        .object
        .as_deref()
        .is_some_and(|name| !is_object_name(name))
    {
        return Err(call.invalid("`object` is not an object name"));
    }
    let core = ApiVersion::parse("v1").ok_or_else(|| call.failed(ClusterError::Malformed))?;
    let path = object_path(&core, args.namespace.as_deref(), "events", None)
        .map_err(|err| call.failed(err))?;
    let mut fields = Vec::new();
    if let Some(object) = &args.object {
        fields.push(format!("involvedObject.name={object}"));
    }
    if args.warnings_only {
        fields.push("type=Warning".to_owned());
    }
    let fields = (!fields.is_empty()).then(|| fields.join(","));
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_EVENTS, grant, MAX_ITEMS)? as usize;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    // The API pages by name, not by time: take a full page, then the newest.
    let selectors = [("fieldSelector", fields.as_deref())];
    let (mut events, more) = list(&client, &path, &selectors, MAX_ITEMS, "Event")
        .await
        .map_err(|err| call.failed(err))?;
    // RFC 3339 in UTC sorts as text.
    events.sort_by(|a, b| last_seen(b).cmp(last_seen(a)));
    let mut truncated = more || events.len() > limit;
    events.truncate(limit);
    let mut events: Vec<Value> = events.iter().map(brief).collect();
    truncated |= fit(&mut events);
    let rows = events.len();
    let payload = json!({ "events": events, "truncated": truncated });
    Ok(call.ok(&payload, Some(rows), Some(truncated)))
}

/// The newest of the times an event may carry; which are set depends on the
/// component that wrote it.
fn last_seen(event: &Value) -> &str {
    [
        &event["series"]["lastObservedTime"],
        &event["lastTimestamp"],
        &event["eventTime"],
        &event["metadata"]["creationTimestamp"],
    ]
    .into_iter()
    .find_map(Value::as_str)
    .unwrap_or_default()
}

fn brief(event: &Value) -> Value {
    let about = &event["involvedObject"];
    json!({
        "last_seen": last_seen(event),
        "type": event["type"],
        "reason": event["reason"],
        "object": { "kind": about["kind"], "name": about["name"], "namespace": about["namespace"] },
        "count": event["count"],
        "message": event["message"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_is_dated_by_the_first_time_it_carries() {
        let created = json!({ "metadata": { "creationTimestamp": "2026-01-01T00:00:00Z" } });
        assert_eq!(last_seen(&created), "2026-01-01T00:00:00Z");
        let mut seen = created.clone();
        seen["lastTimestamp"] = "2026-01-02T00:00:00Z".into();
        assert_eq!(last_seen(&seen), "2026-01-02T00:00:00Z");
        assert_eq!(last_seen(&json!({})), "");
    }
}
