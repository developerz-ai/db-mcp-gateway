//! sqlx's statement lines, made readable. Target pools turn statement logging
//! off (`exec::pg::config`), so every `sqlx::query` line is about the
//! gateway's own database, the state DB or the MySQL permissions store. sqlx
//! says neither that nor what to do: `UNLISTEN *` or `SELECT 1` in a slow line
//! reads like a caller's statement.

use std::fmt;

use serde_json::{Map, Value};
use tracing::{Event, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

const STATEMENT_TARGET: &str = "sqlx::query";
/// sqlx's marker of a slow line.
const SLOW: &str = "slow_threshold";
/// The whole statement, empty when `summary` already holds all of it.
const STATEMENT: &str = "db.statement";
const REMEDY: &str = "the gateway's own database answered slowly, not a target: check its load, \
                      locks and network (runbook: GatewayStateDbPoolSaturated)";

/// The JSON formatter `E`, with [`annotate`] applied to statement lines. All
/// other events go straight through.
#[derive(Debug)]
pub(super) struct OwnDbLines<E>(pub(super) E);

impl<S, N, E> FormatEvent<S, N> for OwnDbLines<E>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    E: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        if event.metadata().target() != STATEMENT_TARGET {
            return self.0.format_event(ctx, writer, event);
        }
        let mut line = String::new();
        self.0.format_event(ctx, Writer::new(&mut line), event)?;
        match serde_json::from_str(&line) {
            Ok(fields) => writeln!(writer, "{}", annotate(fields)),
            Err(_) => writer.write_str(&line),
        }
    }
}

fn annotate(mut fields: Map<String, Value>) -> Value {
    let statement = fields.get(STATEMENT).and_then(Value::as_str).map(str::trim);
    match statement.map(str::to_owned) {
        Some(statement) if statement.is_empty() => {
            fields.shift_remove(STATEMENT);
        }
        Some(statement) => {
            fields.insert(STATEMENT.to_owned(), statement.into());
        }
        None => {}
    }
    fields.insert("store".to_owned(), "gateway".into());
    if fields.contains_key(SLOW) {
        fields.insert("remedy".to_owned(), REMEDY.into());
    }
    Value::Object(fields)
}
