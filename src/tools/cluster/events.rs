//! `k8s_events`: recent events of a namespace, or of the cluster, newest
//! first, cut down to what an incident needs.

use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::name::is_object_name;
use crate::exec::k8s::resource::object_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::args;
use super::call::{Answer, Call, audited, fit, header};
use super::get::MAX_ITEMS;
use super::grant::EVERY_NAMESPACE;
use super::list::{SCAN_ITEMS, list};

const TOOL: &str = crate::mcp::protocol::K8S_EVENTS_TOOL;
const DEFAULT_EVENTS: u32 = 50;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default, deserialize_with = "args::namespace")]
    namespace: Option<String>,
    /// Only events about the object of this name.
    #[serde(default)]
    object: Option<String>,
    #[serde(default)]
    warnings_only: bool,
    #[serde(default, deserialize_with = "args::count")]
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
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.read(&args.server, args.namespace.as_deref(), &EVERY_NAMESPACE)?;
    call.check_namespace(args.namespace.as_deref())?;
    if args
        .object
        .as_deref()
        .is_some_and(|name| !is_object_name(name))
    {
        return Err(call.invalid(
            "`object` takes the bare name of one object, e.g. \"web-1\", without its kind",
        ));
    }
    let path = object_path("v1", args.namespace.as_deref(), "events", None)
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
    // The API pages by name, not by time: read them all, then take the newest.
    let selectors = [("fieldSelector", fields.as_deref())];
    let dated = |event: Value| (last_seen(&event), brief(&event));
    let target = (path.as_str(), "Event");
    let listed = list(&client, target, &selectors, None, SCAN_ITEMS, dated)
        .await
        .map_err(|err| call.failed_to("list", "events", err))?;
    let mut events = listed.items;
    events.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let over = events.len() > limit;
    let mut events: Vec<Value> = events.into_iter().take(limit).map(|(_, e)| e).collect();
    let truncated = fit(&mut events) || over;
    let rows = events.len();
    let payload = json!({
        "events": events, "truncated": truncated, "scan_complete": !listed.more,
    });
    Ok(call.content(payload, rows, truncated || listed.more))
}

/// The newest of the times an event may carry; which are set depends on the
/// component that wrote it.
fn last_seen(event: &Value) -> Option<DateTime<Utc>> {
    [
        &event["series"]["lastObservedTime"],
        &event["lastTimestamp"],
        &event["eventTime"],
        &event["metadata"]["creationTimestamp"],
    ]
    .into_iter()
    .filter_map(|at| at.as_str()?.parse().ok())
    .max()
}

/// `event` as `exec::k8s::scrub` left it, as `k8s_get` shows it: a known
/// reason and type, the object's kind, the count.
fn brief(event: &Value) -> Value {
    let about = &event["involvedObject"];
    json!({
        "last_seen": last_seen(event).map(|at| at.to_rfc3339_opts(SecondsFormat::AutoSi, true)),
        "type": event["type"],
        "reason": event["reason"],
        "object": { "kind": about["kind"] },
        "count": event["count"],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_event_is_dated_by_the_newest_time_it_carries() {
        let mut event = json!({ "metadata": { "creationTimestamp": "2026-01-01T00:00:00Z" } });
        assert_eq!(brief(&event)["last_seen"], "2026-01-01T00:00:00Z");
        event["lastTimestamp"] = "2026-01-02T00:00:00Z".into();
        // Text order puts this one first: `.` sorts before `Z`.
        event["series"]["lastObservedTime"] = "2026-01-02T00:00:00.500000Z".into();
        assert_eq!(brief(&event)["last_seen"], "2026-01-02T00:00:00.500Z");
        assert!(brief(&json!({}))["last_seen"].is_null());
    }
}
