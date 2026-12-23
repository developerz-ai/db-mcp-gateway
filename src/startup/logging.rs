//! The global JSON-per-line stdout subscriber and its dropped-line counter.

mod own_db;

use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing::Subscriber;
use tracing_appender::non_blocking::{ErrorCounter, NonBlockingBuilder, WorkerGuard};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::{Directive, filter_fn};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Used when `RUST_LOG` is unset or empty. Before this default the filter fell
/// back to ERROR, so an unconfigured deploy shipped no operational logs at all.
/// `sqlx::query` stays at WARN: at INFO it logs every statement, agent SQL
/// included, into the operational stream. `sqlx_core::pool::inner` is off: its
/// one line above DEBUG is an ERROR, with the server's own words, for each new
/// connection the pool turned away and will replace, dozens in a failover. The
/// state DB's pools say it once, by its class (`state::pool`).
const DEFAULT_FILTER: &str = "info,sqlx::query=warn,sqlx_core::pool::inner=off";
/// Spec 07 §Stream: the stdout audit sink is an export, not a log level choice.
/// `boot` carries the one record of why the gateway did not start. Both are
/// pinned on top of any `RUST_LOG`, so `RUST_LOG=warn` or `off` cannot
/// silence them.
const ALWAYS_ON: [&str; 2] = ["audit_stream=info", "boot=error"];
const DROPPED_LINES_SAMPLE: Duration = Duration::from_secs(15);
/// Lines that wait for a slow stdout. The queue takes 32 bytes for each from
/// the start, and the lines on top once they wait: at 1 KiB a line this many
/// are 32 MiB. The library's own 128,000 would be 4 and 125.
const QUEUED_LINES: usize = 32 * 1024;

/// Install the global JSON-per-line stdout subscriber for Loki (see
/// docs/deployment/logging.md for the field contract). `flatten_event` hoists
/// event fields to the top level so Alloy needs no nested-field stage.
/// `with_current_span(true)` adds the enclosing span as a `span` object, so a
/// line logged deep inside a tool call (a target connect failure) still
/// carries the `tool_dispatch` span's `request_id`, `tool`, `server` and `db`.
/// `with_target(true)` keeps `target`, which `audit_stream` events set
/// explicitly so operators route the SIEM export separately.
///
/// Writes go through `tracing_appender::non_blocking` so a slow stdout consumer
/// never blocks the request path; when its queue is full lines are dropped and
/// counted — export that count with [`spawn_dropped_lines_exporter`]. The
/// returned guard MUST outlive `run` so the queue drains on shutdown.
pub(crate) fn init_logging() -> anyhow::Result<(WorkerGuard, ErrorCounter)> {
    let (writer, guard) = NonBlockingBuilder::default()
        .buffered_lines_limit(QUEUED_LINES)
        .finish(std::io::stdout());
    let dropped = writer.error_counter();
    let filter = env_filter(std::env::var("RUST_LOG").ok().as_deref())?;
    json_subscriber(filter, writer).try_init()?;
    Ok((guard, dropped))
}

fn json_subscriber<W>(filter: EnvFilter, writer: W) -> impl Subscriber + Send + Sync + 'static
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_target(true)
        .with_writer(writer)
        .map_event_format(own_db::OwnDbLines)
        .finish()
        .with(filter_fn(|metadata| {
            !carries_caller_data(metadata.target())
        }))
}

/// Targets whose text is a caller's or a database's own. The SQL parser's
/// debug lines carry statement text and whole syntax trees. A Postgres notice
/// is whatever a function on the target passed to `RAISE`, row values
/// included; on the state DB it only repeats at every boot that the migrations
/// table exists. A filter of its own rather than a directive: no `RUST_LOG`
/// value, span directives included, turns them on.
fn carries_caller_data(target: &str) -> bool {
    target == "sqlparser" || target.starts_with("sqlparser::") || target == "sqlx::postgres::notice"
}

/// Invalid `RUST_LOG` directives are skipped, as before — a typo in a log
/// level must not take the gateway down.
fn env_filter(rust_log: Option<&str>) -> anyhow::Result<EnvFilter> {
    let base = match rust_log.map(str::trim) {
        None | Some("") => EnvFilter::new(DEFAULT_FILTER),
        Some(directives) => EnvFilter::builder().parse_lossy(directives),
    };
    ALWAYS_ON.iter().try_fold(base, |filter, directive| {
        Ok(filter.add_directive(directive.parse::<Directive>()?))
    })
}

/// Publish the non-blocking writer's dropped-line count as
/// `log_lines_dropped_total` until `shutdown`.
pub(crate) fn spawn_dropped_lines_exporter(dropped: ErrorCounter, shutdown: CancellationToken) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(DROPPED_LINES_SAMPLE);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let total = u64::try_from(dropped.dropped_lines()).unwrap_or(u64::MAX);
                    metrics::counter!("log_lines_dropped_total").absolute(total);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests;
