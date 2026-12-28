//! The report as text, for a terminal or a chat message.

use std::fmt::Display;

use chrono::{DateTime, SecondsFormat, Utc};
use db_mcp_gateway::config::GrantScope;
use db_mcp_gateway::state::audit::report::{
    AbandonedCall, Activity, Caller, Refusal, SlowCall, ToolCalls, Top,
};

use super::Report;
use super::grants::{GrantReview, UnneededGrant};

pub fn render(report: &Report) -> String {
    let window = &report.window;
    let mut out = format!(
        "report: {} to {} ({}; the log keeps {} days)\n",
        time(window.from),
        time(window.to),
        report.since,
        report.retention_days
    );
    match window.log_starts {
        None => out.push_str("note: the audit log is empty\n"),
        Some(at) if at > window.from => {
            line(
                &mut out,
                format_args!(
                    "note: the audit log starts at {}, inside this window",
                    time(at)
                ),
            );
        }
        Some(_) => {}
    }
    activity(&mut out, &report.activity);
    grants(&mut out, &report.grants);
    out
}

fn activity(out: &mut String, found: &Activity) {
    heading(out, "calls by tool and outcome (ms):");
    line(
        out,
        "     calls       p50       p95       max  tool / outcome",
    );
    list(out, &found.calls, tool_calls);
    heading(
        out,
        "refusals and errors, and what the same caller did next:",
    );
    list(out, &found.refusals, refusal);
    heading(out, "callers:");
    line(out, "     calls    errors  last call             user_sub");
    list(out, &found.callers, caller);
    heading(out, "abandoned calls (no completion recorded):");
    list(out, &found.abandoned, abandoned);
    heading(out, "slowest calls that worked:");
    if found.slowest.is_empty() {
        line(out, "  none");
    }
    for call in &found.slowest {
        slow(out, call);
    }
}

fn grants(out: &mut String, review: &GrantReview) {
    heading(out, "grants nobody needed:");
    if let Some(why) = &review.not_judged {
        line(out, format_args!("  not judged: {why}"));
        return;
    }
    list(out, &review.unneeded, unneeded);
    heading(out, "service accounts without a call:");
    if review.silent_service_accounts.is_empty() {
        line(out, "  none");
    }
    for account in &review.silent_service_accounts {
        line(out, format_args!("  {account}"));
    }
}

fn list<T>(out: &mut String, top: &Top<T>, each: fn(&mut String, &T)) {
    if top.items.is_empty() {
        line(out, "  none");
    }
    for item in &top.items {
        each(out, item);
    }
    if top.cut {
        let more = top.total.saturating_sub(top.items.len());
        line(
            out,
            format_args!("  and {more} more, not shown ({} in all)", top.total),
        );
    }
}

fn tool_calls(out: &mut String, group: &ToolCalls) {
    let ms = |value: Option<i64>| value.map_or_else(|| "-".to_string(), |ms| ms.to_string());
    line(
        out,
        format_args!(
            "{:>10}{:>10}{:>10}{:>10}  {} / {}",
            group.calls,
            ms(group.p50_ms),
            ms(group.p95_ms),
            ms(group.max_ms),
            group.tool,
            group.outcome
        ),
    );
}

fn refusal(out: &mut String, found: &Refusal) {
    let message = found.message.as_deref().unwrap_or("(no message)");
    line(
        out,
        format_args!("  {}x {}: {message}", found.calls, found.outcome),
    );
    let next = match &found.next_tool {
        Some(tool) => format!(
            "next call mostly {tool}, worked {}, none {}",
            percent(found.next_succeeded, found.calls),
            percent(found.next_none, found.calls)
        ),
        None => "no next call".to_string(),
    };
    line(
        out,
        format_args!("      {} caller(s); {next}", found.callers),
    );
}

fn caller(out: &mut String, found: &Caller) {
    line(
        out,
        format_args!(
            "{:>10}{:>10}  {}  {}",
            found.calls,
            percent(found.errors, found.calls),
            time(found.last_call),
            found.user_sub
        ),
    );
}

fn abandoned(out: &mut String, call: &AbandonedCall) {
    line(
        out,
        format_args!(
            "  {}  {}  {} on {}/{} (access: {})",
            time(call.occurred_at),
            call.request_id,
            call.tool,
            call.server.as_deref().unwrap_or("-"),
            call.database.as_deref().unwrap_or("-"),
            call.access.as_deref().unwrap_or("not known")
        ),
    );
}

fn slow(out: &mut String, call: &SlowCall) {
    line(
        out,
        format_args!(
            "{:>10} ms  {}  {} on {}/{}",
            call.elapsed_ms,
            call.request_id,
            call.tool,
            call.server.as_deref().unwrap_or("-"),
            call.database.as_deref().unwrap_or("-")
        ),
    );
}

fn unneeded(out: &mut String, found: &UnneededGrant) {
    let holder = match (&found.group, &found.user) {
        (Some(group), _) => format!("group {group}"),
        (None, user) => format!("user {}", user.as_deref().unwrap_or("-")),
    };
    let mut target = found.server.clone();
    if let Some(database) = &found.database {
        target = format!("{target}/{database}");
    }
    match &found.scope {
        Some(GrantScope::ClusterWide) => target.push_str(" (cluster wide)"),
        Some(GrantScope::Namespaces(names)) => {
            target = format!("{target} (namespaces {})", names.join(", "));
        }
        None => {}
    }
    if !found.except.is_empty() {
        target = format!("{target} except {}", found.except.join(", "));
    }
    let verdict = match found.used_for {
        None => "unused".to_string(),
        Some(action) => format!("used for {action} only"),
    };
    let expiry = found
        .expires_at
        .map_or_else(String::new, |at| format!(", expires {}", time(at)));
    line(
        out,
        format_args!(
            "  {verdict}: {holder}, {} on {target} ({}{expiry})",
            found.action, found.grant
        ),
    );
}

fn time(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn percent(part: i64, whole: i64) -> String {
    format!("{:.1}%", 100.0 * part as f64 / whole.max(1) as f64)
}

fn heading(out: &mut String, title: &str) {
    out.push('\n');
    line(out, title);
}

/// One line of the report. A name in it may hold a control character, which a
/// terminal would obey.
fn line(out: &mut String, text: impl Display) {
    let text = text.to_string();
    out.extend(text.chars().map(|c| if c.is_control() { ' ' } else { c }));
    out.push('\n');
}
