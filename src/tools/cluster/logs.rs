//! `k8s_logs`: the end of one container's log, never followed. What an
//! application prints is shown as printed.
//!
//! The kubelet goes back `tailLines` from the end, writes forwards and stops
//! at `limitBytes`, so its byte limit drops the newest lines, where a crash
//! is. The gateway therefore reads up to [`READ_MAX_BYTES`], asks for fewer
//! lines when that is not enough, and cuts the old end itself.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::Access;
use crate::exec::answer_memory::Checkpoint;
use crate::exec::k8s::name::{is_label, is_object_name};
use crate::exec::k8s::resource::PODS;
use crate::exec::k8s::{ClusterClient, ClusterError};
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::args::parse_arguments;
use crate::tools::audit_dispatch::reject_arguments;
use crate::tools::tabular::caps::TruncatedBy;

use super::args;
use super::call::{Answer, Call, audited, header};
use super::grant::EVERY_NAMESPACE;
use super::near::Named;

const TOOL: &str = crate::mcp::protocol::K8S_LOGS_TOOL;
const DEFAULT_LINES: u32 = 200;
const MAX_LINES: u32 = 5000;
/// Most bytes of the log one answer shows.
const MAX_BYTES: usize = 256 * 1024;
/// Most bytes of it one request reads: 200 lines of the 16 KiB at which
/// containerd splits one fit.
const READ_MAX_BYTES: usize = 4 * 1024 * 1024;
/// A runtime writes a long line in parts, which the kubelet counts as lines and
/// joins again. No runtime known splits below this.
const PART_MIN_BYTES: usize = 8 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Arguments {
    server: String,
    namespace: String,
    pod: String,
    #[serde(default)]
    container: Option<String>,
    #[serde(default, deserialize_with = "args::count")]
    tail_lines: Option<u32>,
    #[serde(default, deserialize_with = "args::seconds")]
    since_seconds: Option<u32>,
    /// The container's previous, terminated instance.
    #[serde(default)]
    previous: bool,
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn run(ctx: ToolCtx<'_>, id: Value, arguments: Option<Value>) -> Response {
    let args: Arguments = match parse_arguments(arguments) {
        Ok(args) => args,
        Err(message) => return reject_arguments(ctx, id, TOOL, &message).await,
    };
    let container = args.container.as_deref().unwrap_or("-");
    let what = format!(
        "logs pod/{} container={container} previous={}",
        args.pod, args.previous
    );
    let reason = args.reason.as_deref();
    let header = header(ctx, TOOL, &args.server, &args.namespace, &what, reason);
    let args = &args;
    audited(ctx, id, header, |call| compute(call, args)).await
}

async fn compute(call: Call<'_>, args: &Arguments) -> Answer {
    let namespace = Some(args.namespace.as_str());
    let cluster = call.read(&args.server, namespace, &EVERY_NAMESPACE)?;
    call.check_namespace(namespace)?;
    if !is_object_name(&args.pod) {
        return Err(call.invalid(
            "`pod` takes the full name of one pod; k8s_get with \"resource\": \"pods\" lists them",
        ));
    }
    if args.container.as_deref().is_some_and(|c| !is_label(c)) {
        return Err(call.invalid(
            "`container` takes one container name of the pod, e.g. \"main\"; k8s_get shows them",
        ));
    }
    if args.since_seconds == Some(0) {
        return Err(call.invalid("`since_seconds` must be at least 1, e.g. 600"));
    }
    let grant = &cluster.constraints;
    let lines = call.limit(
        "tail_lines",
        args.tail_lines,
        DEFAULT_LINES,
        grant,
        MAX_LINES,
    )?;
    let pod = PODS
        .path(namespace, Some(&args.pod))
        .map_err(|err| call.failed(err))?;
    let client = call.open(&cluster, Access::ReadOnly).await?;
    let since = args.since_seconds.map(|s| s.to_string());
    let mut query = vec![("timestamps", "true")];
    if let Some(container) = &args.container {
        query.push(("container", container));
    }
    if let Some(since) = &since {
        query.push(("sinceSeconds", since));
    }
    if args.previous {
        query.push(("previous", "true"));
    }
    let (log, asked) = match read_end(&client, &format!("{pod}/log"), &query, lines).await {
        Ok(read) => read,
        // Which one it is, the refusal says in words the gateway does not pass
        // on.
        Err(ClusterError::Invalid) => {
            return Err(call.invalid(
                "the cluster has no such log: a pod of several containers needs `container`, a \
                 container that has not started has none yet, and `previous` needs an earlier \
                 run; k8s_get on the pod shows its containers and their states",
            ));
        }
        Err(ClusterError::TooLarge) => {
            return Err(call.invalid(
                "the last line of this log alone is more than the 4 MiB the gateway reads, so its \
                 end cannot be shown, whatever the arguments",
            ));
        }
        Err(err) => {
            let named = Named {
                resource: &PODS,
                namespace,
                name: &args.pod,
            };
            let refused = call.failed_to("get", "pods/log", err);
            return Err(call.or_near(refused, &client, grant, named).await);
        }
    };
    let (shown, cut) = newest(&log, lines as usize);
    let truncated_by = match cut {
        // Fewer lines than wanted were read, for their size.
        _ if asked <= lines => Some(TruncatedBy::ByteCap),
        Some(Cut::Bytes) => Some(TruncatedBy::ByteCap),
        Some(Cut::Lines) if lines < args.tail_lines.unwrap_or(DEFAULT_LINES) => {
            Some(TruncatedBy::GrantRowLimit)
        }
        Some(Cut::Lines) => Some(TruncatedBy::Limit),
        None => None,
    };
    let rows = shown.lines().count();
    let mut payload = json!({ "log": shown, "truncated": truncated_by.is_some() });
    if let Some(by) = truncated_by {
        payload["truncated_by"] = json!(by);
    }
    Ok(call.content(payload, rows, truncated_by.is_some()))
}

/// The end of the log at `path`, and how many lines from the end it starts:
/// one more than `lines`, to know that there are more, or fewer than `lines`
/// where those are more bytes than one request reads.
async fn read_end(
    client: &ClusterClient,
    path: &str,
    query: &[(&str, &str)],
    lines: u32,
) -> Result<(String, u32), ClusterError> {
    let bytes = (READ_MAX_BYTES + 1).to_string();
    let mut asked = lines + 1;
    let before = Checkpoint::here();
    loop {
        let tail = asked.to_string();
        let mut query = query.to_vec();
        query.extend([("tailLines", tail.as_str()), ("limitBytes", bytes.as_str())]);
        let (log, cut) = client.get_text(path, &query, READ_MAX_BYTES).await?;
        // What was cut off is the end.
        if !cut {
            return Ok((log, asked));
        }
        if asked == 1 {
            return Err(ClusterError::TooLarge);
        }
        drop(log);
        before.restore();
        asked = (asked / 4).max(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cut {
    Lines,
    Bytes,
}

/// The last `lines` lines of `log` in at most [`MAX_BYTES`], and what cut it.
/// Whole lines, unless the last one alone is larger: then the end of that.
fn newest(log: &str, lines: usize) -> (&str, Option<Cut>) {
    let read = log.lines().count();
    let older = log.split_inclusive('\n').take(read.saturating_sub(lines));
    let mut shown = &log[older.map(str::len).sum::<usize>()..];
    let parts: usize = log
        .lines()
        .map(|line| 1 + line.len() / PART_MIN_BYTES)
        .sum();
    let mut cut = (parts > lines).then_some(Cut::Lines);
    if shown.len() > MAX_BYTES {
        cut = Some(Cut::Bytes);
        shown = &shown[shown.ceil_char_boundary(shown.len() - MAX_BYTES)..];
        if let Some((_, whole)) = shown.split_once('\n')
            && !whole.is_empty()
        {
            shown = whole;
        }
    }
    (shown, cut)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn log(lines: impl IntoIterator<Item = String>) -> String {
        lines.into_iter().map(|line| line + "\n").collect()
    }

    #[test]
    fn a_log_within_both_limits_is_whole() {
        for whole in [
            String::new(),
            "no line end".into(),
            log((1..=3).map(|n| n.to_string())),
        ] {
            assert_eq!(newest(&whole, 3), (whole.as_str(), None));
        }
    }

    #[test]
    fn one_line_more_than_asked_for_is_a_cut() {
        assert_eq!(newest("1\n2\n3\n", 2), ("2\n3\n", Some(Cut::Lines)));
        assert_eq!(newest("1\n2\n3", 1), ("3", Some(Cut::Lines)));
    }

    /// The kubelet gave six parts for six lines, which are three.
    #[test]
    fn lines_that_came_in_parts_count_as_those() {
        let split = log(["x", "y", "z"].map(|c| c.repeat(20 * 1024)));
        assert_eq!(newest(&split, 5), (split.as_str(), Some(Cut::Lines)));
        assert_eq!(newest(&split, 200), (split.as_str(), None));
    }

    #[test]
    fn the_byte_limit_keeps_the_newest_whole_lines() {
        let long = log((0..200).map(|n| format!("{n} {}", "é".repeat(1000))));
        let (shown, cut) = newest(&long, 200);
        assert_eq!(cut, Some(Cut::Bytes));
        assert!(shown.len() <= MAX_BYTES && shown.len() > MAX_BYTES - 4096);
        assert!(long.ends_with(shown) && shown.starts_with(|c: char| c.is_ascii_digit()));
    }

    #[test]
    fn of_a_line_larger_than_the_limit_the_end_is_shown() {
        let huge = log(["first".into(), format!("HEAD{}TAIL", "é".repeat(MAX_BYTES))]);
        let (shown, cut) = newest(&huge, 200);
        assert_eq!(cut, Some(Cut::Bytes));
        assert!(shown.ends_with("éTAIL\n") && shown.len() <= MAX_BYTES);
        assert!(shown.len() > MAX_BYTES - 4);
    }
}
