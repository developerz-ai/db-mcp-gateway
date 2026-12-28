//! `k8s_get`: one object, or a bounded list, of a kind in
//! `exec::k8s::resource::SERVED`, each cut down to the fields its kind's shape
//! names (`exec::k8s::redact`). A Secret and a ConfigMap answer their key
//! names only, and a Secret is never listed.
//!
//! Action: `cluster_read` on the namespace; without one the call spans the
//! cluster (or reads a kind that belongs to no namespace) and needs
//! `cluster_wide`.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::answer_memory::Checkpoint;
use crate::exec::k8s::name::is_object_name;
use crate::exec::k8s::resource::{Resource, SERVED};
use crate::exec::k8s::{ClusterError, scrub};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::args;
use super::call::{Answer, Call, RESULT_MAX_BYTES, audited, fit, header};
use super::grant::{EVERY_NAMESPACE, NO_NAMESPACE};
use super::list::list;
use super::near::Named;

const TOOL: &str = crate::mcp::protocol::K8S_GET_TOOL;
const DEFAULT_ITEMS: u32 = 100;
pub(super) const MAX_ITEMS: u32 = 500;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    /// Plural: `pods`, `deployments`; or the kind: `Pod`.
    resource: String,
    #[serde(default, deserialize_with = "args::namespace")]
    namespace: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    label_selector: Option<String>,
    #[serde(default)]
    field_selector: Option<String>,
    #[serde(default, deserialize_with = "args::count")]
    limit: Option<u32>,
    /// The `continue` of the answer before.
    #[serde(default, rename = "continue")]
    from: Option<String>,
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
    audited(ctx, id, header, |call| compute(call, args)).await
}

/// What the audit row says was asked: a kind served by its one plural, however
/// the caller spelled it, so that a search for `get secrets/` finds them all.
fn describe(args: &Arguments) -> String {
    let served = Resource::served(&args.resource);
    let kind = served.map_or(args.resource.as_str(), |resource| resource.plural);
    let mut what = format!("get {kind}");
    for (label, value) in [
        ("/", &args.name),
        (" labels=", &args.label_selector),
        (" fields=", &args.field_selector),
        (" continue=", &args.from),
    ] {
        if let Some(value) = value {
            what.push_str(label);
            what.push_str(value);
        }
    }
    what
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let resource = Resource::served(&args.resource);
    let (namespace, whole) = match resource {
        // A grant on the namespace it is asked with does not reach it.
        Some(resource) if !resource.namespaced => (None, &NO_NAMESPACE),
        _ => (args.namespace.as_deref(), &EVERY_NAMESPACE),
    };
    let cluster = call.read(&args.server, namespace, whole)?;
    let Some(resource) = resource else {
        let served: Vec<&str> = SERVED.iter().map(|resource| resource.plural).collect();
        return Err(call.invalid(&format!("`resource` must be one of {}", served.join(", "))));
    };
    call.check_namespace(args.namespace.as_deref())?;
    if args
        .name
        .as_deref()
        .is_some_and(|name| !is_object_name(name))
    {
        return Err(call.invalid(
            "`name` takes the name of one object, e.g. \"web-1\"; to match several leave it out \
             and pass `label_selector`",
        ));
    }
    let grant = &cluster.constraints;
    let limit = call.limit("limit", args.limit, DEFAULT_ITEMS, grant, MAX_ITEMS)?;
    // The grant was judged on the namespace the caller named. A kind outside
    // namespaces must not be read on the strength of one.
    match (&args.namespace, resource.namespaced, &args.name) {
        (Some(_), false, _) => {
            return Err(call.invalid(&format!(
                "{} belong to no namespace; drop `namespace`",
                resource.plural
            )));
        }
        (None, true, Some(_)) => return Err(call.invalid("`name` needs its `namespace`")),
        // A list of Secrets is every value of them in one answer; only its
        // key names would be shown, but all of it would be read.
        (_, _, None) if resource.kind == "Secret" => {
            return Err(call.invalid("Secrets are never listed; name one with `name`"));
        }
        _ => {}
    }
    let path = resource
        .path(args.namespace.as_deref(), args.name.as_deref())
        .map_err(|err| call.failed(err))?;
    if let Some(name) = args.name.as_deref() {
        // Dropped in silence they would mislead; passed on they would tell which
        // labels a Secret has, whose values are not shown.
        for (argument, given) in [
            ("continue", &args.from),
            ("label_selector", &args.label_selector),
            ("field_selector", &args.field_selector),
        ] {
            if given.is_some() {
                return Err(call.invalid(&format!(
                    "`{argument}` is for a list; drop it, or drop `name`"
                )));
            }
        }
        let client = call.open(&cluster, Access::ReadOnly).await?;
        let object = match client.get(&path).await {
            Ok(object) => object,
            Err(err) => {
                let named = Named {
                    resource,
                    namespace: args.namespace.as_deref(),
                    name,
                };
                let refused = call.failed_to("get", resource.plural, err);
                return Err(call.or_near(refused, &client, grant, named).await);
            }
        };
        let object = scrub(resource.kind, object);
        if object.to_string().len() > RESULT_MAX_BYTES {
            return Err(call.failed(ClusterError::TooLarge));
        }
        return Ok(call.content(json!({ "object": object }), 1, false));
    }
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let selectors = [
        ("labelSelector", args.label_selector.as_deref()),
        ("fieldSelector", args.field_selector.as_deref()),
    ];
    let (from, want) = (args.from.as_deref(), limit as usize);
    let target = (path.as_str(), resource.kind);
    let failed = |err| match err {
        ClusterError::Invalid => call.invalid(
            "the cluster API refused the list: check `label_selector`, e.g. \"app=web,tier!=db\", \
             `field_selector`, which knows few fields of a kind, e.g. \"status.phase=Running\" of \
             pods or \"metadata.name=web\", and `continue`, which goes back unchanged",
        ),
        err => call.failed_to("list", resource.plural, err),
    };
    let before = Checkpoint::here();
    let mut listed = list(&client, target, &selectors, from, want, |item| item)
        .await
        .map_err(failed)?;
    // The token leads past everything that was read. Where the answer holds
    // less, ask again for what it holds, so that nothing is skipped.
    while fit(&mut listed.items) {
        let want = listed.items.len();
        if want == 0 {
            return Err(call.failed(ClusterError::TooLarge));
        }
        // Dropped first, and its charge with it: this is not held twice.
        drop(listed);
        before.restore();
        listed = list(&client, target, &selectors, from, want, |item| item)
            .await
            .map_err(failed)?;
    }
    let (count, truncated) = (listed.items.len(), listed.more);
    let mut payload = json!({
        "kind": resource.kind, "items": listed.items, "truncated": truncated,
    });
    if let Some(next) = listed.next {
        payload["continue"] = next.into();
        payload["hint"] = "send `continue` back with the same arguments for the rest".into();
    } else if truncated {
        payload["hint"] = "narrow with namespace, name or a selector".into();
    }
    Ok(call.content(payload, count, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_kind_is_audited_by_its_plural_however_it_was_spelled() {
        let audited = |kind: &str| {
            let args = json!({ "server": "k", "resource": kind, "name": "db" });
            describe(&serde_json::from_value(args).unwrap())
        };
        for kind in ["secrets", "Secret", "sEcReT"] {
            assert_eq!(audited(kind), "get secrets/db");
        }
        assert_eq!(audited("widgets"), "get widgets/db");
    }
}
