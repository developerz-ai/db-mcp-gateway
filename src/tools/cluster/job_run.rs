//! `job_run`: start one run of a CronJob the operator listed. The Job is the
//! CronJob's own template, unchanged: a caller that could write the pod spec
//! could mount any Secret of the namespace.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::exec::Access;
use crate::exec::k8s::resource::namespaced_path;
use crate::exec::k8s::{ClusterError, Write};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::{OutcomeCode, reject_arguments};

use super::call::{Answer, Call, audited, header};
use super::failure::refused;

const TOOL: &str = crate::mcp::protocol::JOB_RUN_TOOL;
/// Leaves room for the suffix in a Job name's 63 bytes.
const NAME_PREFIX_MAX: usize = 48;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    cronjob: String,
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
    let what = format!("run cronjob/{} dry_run={}", args.cronjob, args.dry_run);
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    if !cluster.target.allows_job(&args.namespace, &args.cronjob) {
        return Err(refused(
            OutcomeCode::Forbidden,
            "this cronjob is not in the server's `job_run` list",
            "the operator adds it to the gateway config",
        ));
    }
    let path = |plural, name| {
        namespaced_path("batch/v1", &args.namespace, plural, name).map_err(|err| call.unsent(err))
    };
    let (cronjob_path, jobs_path) = (
        path("cronjobs", Some(args.cronjob.as_str()))?,
        path("jobs", None)?,
    );
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let cronjob = client
        .get(&cronjob_path, &[])
        .await
        .map_err(|err| call.unsent(err))?;
    let job =
        job_of(&args.cronjob, &cronjob).ok_or_else(|| call.unsent(ClusterError::Malformed))?;
    client
        .write(Write::Create, &jobs_path, &job, args.dry_run)
        .await
        .map_err(|err| call.failed_write(err))?;
    let payload = json!({ "job": job["metadata"]["name"], "dry_run": args.dry_run });
    Ok(call.changed(&payload, args.dry_run))
}

/// What `kubectl create job --from=cronjob/<name>` creates.
fn job_of(cronjob_name: &str, cronjob: &Value) -> Option<Value> {
    let template = &cronjob["spec"]["jobTemplate"];
    if !template["spec"].is_object() {
        return None;
    }
    let prefix: String = cronjob_name.chars().take(NAME_PREFIX_MAX).collect();
    let suffix = Uuid::new_v4().simple().to_string();
    let name = format!("{}-m{}", prefix.trim_end_matches(['-', '.']), &suffix[..10]);
    let mut annotations = template["metadata"]["annotations"].clone();
    if !annotations.is_object() {
        annotations = json!({});
    }
    annotations["cronjob.kubernetes.io/instantiate"] = "manual".into();
    Some(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "labels": template["metadata"]["labels"],
            "annotations": annotations,
            "ownerReferences": [{
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "name": cronjob_name,
                "uid": cronjob["metadata"]["uid"],
                "controller": true,
            }],
        },
        "spec": template["spec"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_job_is_the_cronjobs_own_template() {
        let spec = json!({ "template": { "spec": { "containers": [{ "image": "a" }] } } });
        let cronjob = json!({
            "metadata": { "uid": "u-1" },
            "spec": { "jobTemplate": { "metadata": { "labels": { "a": "b" } }, "spec": spec } },
        });
        let long = format!("{}-x", "n".repeat(NAME_PREFIX_MAX - 1));
        let job = job_of(&long, &cronjob).unwrap();
        assert_eq!(job["spec"], spec);
        assert_eq!(job["metadata"]["labels"], json!({ "a": "b" }));
        let name = job["metadata"]["name"].as_str().unwrap();
        assert!(name.len() <= 63 && !name.contains("--"), "{name}");
        assert!(job_of("x", &json!({})).is_none());
    }
}
