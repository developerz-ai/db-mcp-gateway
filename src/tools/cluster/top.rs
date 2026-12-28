//! `k8s_top`: current CPU and memory of pods or nodes, from the metrics API.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::ClusterError;
use crate::exec::k8s::resource::object_path;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{Reply, reject_arguments};

use super::args;
use super::call::{Answer, Call, audited, fit, header};
use super::get::MAX_ITEMS;
use super::grant::{EVERY_NAMESPACE, NO_NAMESPACE};
use super::list::list;

const TOOL: &str = crate::mcp::protocol::K8S_TOP_TOOL;
/// It answers every object at once, whatever `limit` says.
pub(super) const METRICS_API: &str = "metrics.k8s.io/v1beta1";
const NO_METRICS_API: &str = "this cluster serves no metrics API, which k8s_top reads";
const HINT_NO_METRICS_API: &str = "k8s_top answers here once the cluster's operator installs one, \
                                   e.g. metrics-server; do not retry";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum What {
    #[default]
    Pods,
    Nodes,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    #[serde(default)]
    resource: What,
    #[serde(default, deserialize_with = "args::namespace")]
    namespace: Option<String>,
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
    let what = match args.resource {
        What::Pods => "top pods",
        What::Nodes => "top nodes",
    };
    let scope = args.namespace.as_deref().unwrap_or(CLUSTER_WIDE_TARGET);
    let header = header(ctx, TOOL, &args.server, scope, what, args.reason.as_deref());
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let (namespace, whole) = match args.resource {
        What::Pods => (args.namespace.as_deref(), &EVERY_NAMESPACE),
        // A grant on the namespace they are asked with does not reach them.
        What::Nodes => (None, &NO_NAMESPACE),
    };
    let cluster = call.read(&args.server, namespace, whole)?;
    call.check_namespace(args.namespace.as_deref())?;
    let (plural, kind) = match args.resource {
        What::Pods => ("pods", "PodMetrics"),
        What::Nodes if args.namespace.is_some() => {
            return Err(call.invalid("nodes belong to no namespace; drop `namespace`"));
        }
        What::Nodes => ("nodes", "NodeMetrics"),
    };
    let path = object_path(METRICS_API, args.namespace.as_deref(), plural, None)
        .map_err(|err| call.failed(err))?;
    let limit = call.limit(
        "limit",
        args.limit,
        MAX_ITEMS,
        &cluster.constraints,
        MAX_ITEMS,
    )?;
    let every = args.resource == What::Pods && args.namespace.is_none();
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let (target, want) = ((path.as_str(), kind), limit as usize);
    let listed = list(&client, target, &[], None, want, |item| brief(&item))
        .await
        .map_err(|err| match err {
            ClusterError::TooLarge => call.invalid(&too_many(every)),
            // A list is never missing: the API that serves it is.
            ClusterError::NotFound => {
                let mut refused = call.failed(err);
                refused.error_message = Some(NO_METRICS_API.into());
                refused.reply = Reply::Hinted(HINT_NO_METRICS_API);
                refused
            }
            err => call.failed_to("list", &format!("{plural}.metrics.k8s.io"), err),
        })?;
    let mut usage = listed.items;
    let too_large = fit(&mut usage);
    let truncated = too_large || listed.more;
    let rows = usage.len();
    let mut payload = json!({ "usage": usage, "truncated": truncated });
    if truncated {
        let most = cluster.constraints.row_limit.unwrap_or(MAX_ITEMS);
        let room = Some(most.min(MAX_ITEMS)).filter(|most| !too_large && limit < *most);
        payload["hint"] = the_rest(room, every).into();
    }
    Ok(call.ok(&payload, Some(rows), Some(truncated)))
}

/// Why an answer too large to be read is refused, and what can be asked
/// instead. `every`: the pods are those of all namespaces.
fn too_many(every: bool) -> String {
    let fewer = if every {
        "pass one `namespace`, or "
    } else {
        ""
    };
    format!(
        "the metrics API answers every object at once, whatever `limit`, and this is more than \
         the gateway reads; {fewer}ask metrics_query where the server has it"
    )
}

/// How to see what was left out. `room`: the `limit` that would show more;
/// `every`: as for [`too_many`].
fn the_rest(room: Option<u32>, every: bool) -> String {
    let raise = room.map(|most| format!("raise `limit`, up to {most}"));
    match (raise, every) {
        (Some(raise), true) => format!("{raise}, or call once for each `namespace`"),
        (Some(raise), false) => raise,
        (None, true) => "call once for each `namespace`".to_owned(),
        (None, false) => {
            "this is the most k8s_top shows; no other call of it shows the rest".into()
        }
    }
}

fn brief(item: &Value) -> Value {
    let metadata = &item["metadata"];
    match item["containers"].as_array() {
        Some(containers) => json!({
            "name": metadata["name"],
            "namespace": metadata["namespace"],
            "containers": containers.iter()
                .map(|c| json!({ "name": c["name"], "usage": c["usage"] }))
                .collect::<Vec<_>>(),
        }),
        None => json!({ "name": metadata["name"], "usage": item["usage"] }),
    }
}
