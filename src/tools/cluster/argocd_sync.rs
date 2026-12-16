//! `argocd_sync`: ask Argo CD to apply what an Application already tracks in
//! git. It chooses no revision and asks for no prune, replace or force. What
//! the Application's own manifests ask for (a sync hook, a resource's
//! `sync-options` annotation) still applies: that went through git.
//!
//! Needs a `cluster_wide` grant: an Application's manifests may name any
//! namespace whatever its destination says, so a sync cannot be proven to
//! stay inside one.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::Access;
use crate::exec::k8s::resource::namespaced_path;
use crate::exec::k8s::{ClusterError, Write};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;

use super::call::{Answer, Call, audited, header};

const TOOL: &str = crate::mcp::protocol::ARGOCD_SYNC_TOOL;

/// The Application's own sync options this call carries over. `Replace`,
/// `Force`, `Prune…` and anything unknown stay behind: they delete.
const KEPT_OPTIONS: [&str; 5] = [
    "ApplyOutOfSyncOnly=true",
    "CreateNamespace=true",
    "RespectIgnoreDifferences=true",
    "ServerSideApply=true",
    "Validate=false",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    application: String,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let what = format!("argocd sync {} dry_run={}", args.application, args.dry_run);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, CLUSTER_WIDE_TARGET, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, CLUSTER_WIDE_TARGET)?;
    let path = namespaced_path(
        "argoproj.io/v1alpha1",
        &cluster.target.argocd_namespace,
        "applications",
        Some(&args.application),
    )
    .map_err(|err| call.unsent(err))?;
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let app = client
        .get(&path, &[])
        .await
        .map_err(|err| call.unsent(err))?;
    if !app["operation"].is_null() || app["status"]["operationState"]["phase"] == "Running" {
        return Err(call.unsent(ClusterError::Conflict));
    }
    client
        .write(Write::MergePatch, &path, &operation(&app), args.dry_run)
        .await
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({
        "requested": format!("application/{}", args.application),
        "was": { "sync": app["status"]["sync"]["status"], "health": app["status"]["health"]["status"] },
        "dry_run": args.dry_run,
    });
    Ok(call.changed(&payload, args.dry_run))
}

/// The `operation` Argo CD picks up. Without a revision it syncs the one the
/// Application tracks.
fn operation(app: &Value) -> Value {
    let options: Vec<&Value> = app["spec"]["syncPolicy"]["syncOptions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|option| option.as_str().is_some_and(|o| KEPT_OPTIONS.contains(&o)))
        .collect();
    json!({
        "metadata": { "resourceVersion": app["metadata"]["resourceVersion"] },
        "operation": {
            "initiatedBy": { "username": "db-mcp-gateway" },
            "sync": { "prune": false, "syncOptions": options },
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sync_never_carries_a_deleting_option_or_a_revision() {
        let app = json!({
            "metadata": { "resourceVersion": "7" },
            "spec": { "syncPolicy": { "syncOptions": [
                "ServerSideApply=true", "Replace=true", "Force=true", "PruneLast=true", 3,
            ]}},
        });
        let sync = &operation(&app)["operation"]["sync"];
        assert_eq!(
            sync,
            &json!({ "prune": false, "syncOptions": ["ServerSideApply=true"] })
        );
        assert_eq!(operation(&app)["metadata"]["resourceVersion"], "7");
    }
}
