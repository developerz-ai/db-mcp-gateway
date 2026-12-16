//! `k8s_get`: one object, or a bounded list, of any kind the cluster
//! serves. A Secret answers its key names only (`exec::k8s::redact`).
//!
//! Action: `cluster_read` on the namespace; without one the call spans the
//! cluster (or reads a kind that belongs to no namespace) and needs
//! `cluster_wide`.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::name::{ApiVersion, is_label, is_object_name, is_resource};
use crate::exec::k8s::resource::default_version;
use crate::exec::k8s::{ClusterClient, ClusterError, Resource, scrub};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, RESULT_MAX_BYTES, audited, fit, header};

const TOOL: &str = crate::mcp::protocol::K8S_GET_TOOL;
const DEFAULT_ITEMS: u32 = 100;
pub(super) const MAX_ITEMS: u32 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    /// Plural: `pods`, `deployments`.
    resource: String,
    #[serde(default)]
    api_version: Option<String>,
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    label_selector: Option<String>,
    #[serde(default)]
    field_selector: Option<String>,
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
    let what = describe(&args);
    let scope = args.namespace.as_deref().unwrap_or(CLUSTER_WIDE_TARGET);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, scope, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args, scope)).await
}

fn describe(args: &Arguments) -> String {
    let mut what = format!("get {}", args.resource);
    for (label, value) in [
        ("/", &args.name),
        (" api_version=", &args.api_version),
        (" labels=", &args.label_selector),
        (" fields=", &args.field_selector),
    ] {
        if let Some(value) = value {
            what.push_str(label);
            what.push_str(value);
        }
    }
    what
}

async fn compute(call: Call<'_>, args: &Arguments, scope: &str) -> Answer {
    let cluster = call.read(&args.server, scope)?;
    if !is_resource(&args.resource) {
        return Err(call.invalid("`resource` must be a plural resource name, e.g. `pods`"));
    }
    if args.namespace.as_deref().is_some_and(|ns| !is_label(ns)) {
        return Err(call.invalid("`namespace` is not a namespace name"));
    }
    if args
        .name
        .as_deref()
        .is_some_and(|name| !is_object_name(name))
    {
        return Err(call.invalid("`name` is not an object name"));
    }
    let version = args
        .api_version
        .as_deref()
        .unwrap_or_else(|| default_version(&args.resource));
    let Some(version) = ApiVersion::parse(version) else {
        return Err(call.invalid("`api_version` must be `v1` or `group/version`"));
    };
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_ITEMS, grant, MAX_ITEMS)?;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let resource = Resource::discover(&client, version, &args.resource)
        .await
        .map_err(|err| call.failed(err))?;
    // The grant was judged on the namespace the caller named. A kind outside
    // namespaces must not be read on the strength of one.
    match (&args.namespace, resource.namespaced, &args.name) {
        (Some(_), false, _) => {
            return Err(call.invalid("this kind belongs to no namespace; drop `namespace`"));
        }
        (None, true, Some(_)) => return Err(call.invalid("`name` needs its `namespace`")),
        _ => {}
    }
    let path = resource
        .path(args.namespace.as_deref(), args.name.as_deref())
        .map_err(|err| call.failed(err))?;
    if args.name.is_some() {
        let object = client
            .get(&path, &[])
            .await
            .map_err(|err| call.failed(err))?;
        let object = scrub(&resource.kind, object);
        if object.to_string().len() > RESULT_MAX_BYTES {
            return Err(call.failed(ClusterError::TooLarge));
        }
        return Ok(call.ok(&json!({ "object": object }), Some(1), Some(false)));
    }
    let selectors = [
        ("labelSelector", args.label_selector.as_deref()),
        ("fieldSelector", args.field_selector.as_deref()),
    ];
    let (mut items, more) = list(&client, &path, &selectors, limit, &resource.kind)
        .await
        .map_err(|err| call.failed(err))?;
    let truncated = fit(&mut items) || more;
    let mut payload = json!({ "kind": resource.kind, "items": items, "truncated": truncated });
    if truncated {
        payload["hint"] = "narrow with namespace, name, label_selector or field_selector".into();
    }
    let count = payload["items"].as_array().map_or(0, Vec::len);
    Ok(call.ok(&payload, Some(count), Some(truncated)))
}

/// Up to `limit` scrubbed items, and whether the cluster has more.
pub(super) async fn list(
    client: &ClusterClient,
    path: &str,
    selectors: &[(&str, Option<&str>)],
    limit: u32,
    kind: &str,
) -> Result<(Vec<Value>, bool), ClusterError> {
    let asked = limit.to_string();
    let mut query = vec![("limit", asked.as_str())];
    query.extend(selectors.iter().filter_map(|(k, v)| Some((*k, (*v)?))));
    let mut list = client.get(path, &query).await?;
    let more = list["metadata"]["continue"]
        .as_str()
        .is_some_and(|token| !token.is_empty());
    let Value::Array(items) = list["items"].take() else {
        return Err(ClusterError::Malformed);
    };
    // Not every API behind the server honours `limit`.
    let limit = usize::try_from(limit).unwrap_or(usize::MAX);
    let more = more || items.len() > limit;
    let items = items
        .into_iter()
        .take(limit)
        .map(|item| scrub(kind, item))
        .collect();
    Ok((items, more))
}
