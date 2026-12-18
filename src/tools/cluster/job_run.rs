//! `job_run`: start one run of a CronJob the operator listed. The Job spec is the
//! CronJob's own template, unchanged: a caller that could write the pod spec
//! could mount any Secret of the namespace.

use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::exec::Access;
use crate::exec::k8s::resource::object_path;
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
/// On every Job this tool creates, so an admission policy can select the
/// Jobs the gateway made.
const JOB_RUN_LABEL: &str = "db-mcp-gateway/job-run";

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
    // Named here, so the intent row holds the name before the create is
    // sent: a run whose answer is lost can still find its own Job.
    let job = job_name(&args.cronjob);
    let what = format!(
        "run cronjob/{} as job/{job} dry_run={}",
        args.cronjob, args.dry_run
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let (args, job) = (&args, job.as_str());
    audited(ctx, id, header, |call| compute(call, args, job)).await
}

async fn compute(call: Call<'_>, args: &Arguments, name: &str) -> Answer {
    let cluster = call.act(&args.server, &args.namespace)?;
    if !cluster.target.allows_job(&args.namespace, &args.cronjob) {
        return Err(refused(
            OutcomeCode::Forbidden,
            "this cronjob is not in the server's `job_run` list",
            "the operator adds it to the gateway config",
        ));
    }
    let path = |plural, name| {
        object_path("batch/v1", Some(&args.namespace), plural, name).map_err(|err| call.unsent(err))
    };
    let (cronjob_path, jobs_path) = (
        path("cronjobs", Some(args.cronjob.as_str()))?,
        path("jobs", None)?,
    );
    let client = call.open(&cluster, Access::ReadWrite).await?;
    let cronjob = client
        .get(&cronjob_path)
        .await
        .map_err(|err| call.unsent(err))?;
    let job = job_of(&args.cronjob, &cronjob, name)
        .ok_or_else(|| call.unsent(ClusterError::Malformed))?;
    client
        .write(Write::Create, &jobs_path, &job, args.dry_run)
        .await
        .map_err(|err| {
            let mut outcome = call.failed_write(err);
            if let Some(message) = &mut outcome.error_message {
                message.push_str(&format!("; the Job is named {name}"));
            }
            outcome
        })?;
    let payload = json!({ "job": name, "dry_run": args.dry_run });
    Ok(call.changed(&payload, args.dry_run))
}

/// A fresh name for a Job of `cronjob_name`.
fn job_name(cronjob_name: &str) -> String {
    let prefix: String = cronjob_name.chars().take(NAME_PREFIX_MAX).collect();
    let suffix = Uuid::new_v4().simple().to_string();
    format!("{}-m{}", prefix.trim_end_matches(['-', '.']), &suffix[..10])
}

/// What `kubectl create job --from=cronjob/<name>` creates, named `name`.
fn job_of(cronjob_name: &str, cronjob: &Value, name: &str) -> Option<Value> {
    let template = &cronjob["spec"]["jobTemplate"];
    if !template["spec"].is_object() {
        return None;
    }
    let mut annotations = template["metadata"]["annotations"].clone();
    if !annotations.is_object() {
        annotations = json!({});
    }
    annotations["cronjob.kubernetes.io/instantiate"] = "manual".into();
    let mut labels = template["metadata"]["labels"].clone();
    if !labels.is_object() {
        labels = json!({});
    }
    labels[JOB_RUN_LABEL] = "manual".into();
    Some(json!({
        "apiVersion": "batch/v1",
        "kind": "Job",
        "metadata": {
            "name": name,
            "labels": labels,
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
        let job = job_of("report", &cronjob, "report-m1").unwrap();
        assert_eq!(job["spec"], spec);
        assert_eq!(job["metadata"]["labels"]["a"], "b");
        assert_eq!(job["metadata"]["name"], "report-m1");
        assert!(job_of("x", &json!({}), "x-m1").is_none());
    }

    #[test]
    fn the_job_carries_the_gateway_label_over_the_templates() {
        let pod = json!({ "metadata": { "labels": { "app": "report" } } });
        let cronjob = json!({
            "metadata": { "uid": "u-1" },
            "spec": { "jobTemplate": {
                "metadata": { "labels": { "a": "b", JOB_RUN_LABEL: "scheduled" } },
                "spec": { "template": pod },
            } },
        });
        let job = job_of("report", &cronjob, "report-m1").unwrap();
        let labels = json!({ "a": "b", JOB_RUN_LABEL: "manual" });
        assert_eq!(job["metadata"]["labels"], labels);
        assert_eq!(job["spec"]["template"], pod);
        let bare = json!({ "spec": { "jobTemplate": { "spec": {} } } });
        let job = job_of("report", &bare, "report-m1").unwrap();
        assert_eq!(
            job["metadata"]["labels"],
            json!({ JOB_RUN_LABEL: "manual" })
        );
    }

    #[test]
    fn a_job_name_fits_and_is_fresh() {
        let long = format!("{}-x", "n".repeat(NAME_PREFIX_MAX - 1));
        let name = job_name(&long);
        assert!(name.len() <= 63 && !name.contains("--"), "{name}");
        assert_ne!(job_name("report"), job_name("report"));
    }
}
