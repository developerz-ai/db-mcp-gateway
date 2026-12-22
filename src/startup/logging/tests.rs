use std::sync::{Arc, Mutex};

use super::env_filter;

/// Render what `filter` lets through for one audit-stream and one
/// operational INFO event and one agent-SQL `sqlx::query` INFO event.
fn emitted(rust_log: Option<&str>) -> String {
    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(env_filter(rust_log).expect("filter"))
        .with_target(true)
        .with_ansi(false)
        .with_writer(move || BufSink(sink.clone()))
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(target: "audit_stream", "audit-row");
        tracing::info!("operational-line");
        tracing::info!(target: "sqlx::query", "select agent_sql");
    });
    let bytes = buf.lock().expect("buffer").clone();
    String::from_utf8(bytes).expect("utf8")
}

struct BufSink(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for BufSink {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("buffer").extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn unset_or_empty_rust_log_logs_info_but_not_agent_sql() {
    for unset in [None, Some(""), Some("  ")] {
        let out = emitted(unset);
        assert!(out.contains("operational-line"), "{unset:?}: {out}");
        assert!(out.contains("audit-row"), "{unset:?}: {out}");
        assert!(!out.contains("agent_sql"), "{unset:?}: {out}");
    }
}

/// The driver logs an `ERROR` for each connection a pool turned away, with the
/// server's words, although the pool goes on trying. `RUST_LOG` brings it back.
#[test]
fn the_drivers_line_for_each_refused_connection_is_off_by_default() {
    let logged = |rust_log| {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = buf.clone();
        let filter = env_filter(rust_log).expect("filter");
        let subscriber = super::json_subscriber(filter, move || BufSink(sink.clone()));
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(target: "sqlx_core::pool::inner", "error returned from after_connect");
        });
        let bytes = buf.lock().expect("buffer").clone();
        !bytes.is_empty()
    };
    assert!(!logged(None));
    assert!(logged(Some("info")));
}

/// U6: a line with no fields of its own, logged inside the dispatch span,
/// still names the request, tool and server.
#[test]
fn events_inside_a_span_carry_the_span_fields() {
    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = buf.clone();
    let subscriber = super::json_subscriber(env_filter(None).expect("filter"), move || {
        BufSink(sink.clone())
    });
    tracing::subscriber::with_default(subscriber, || {
        let span = tracing::info_span!(
            "tool_dispatch",
            request_id = "req-1",
            tool = "run_query",
            server = "local",
            db = "app"
        );
        span.in_scope(|| tracing::warn!(error_kind = "io", "target connection failed"));
    });
    let bytes = buf.lock().expect("buffer").clone();
    let line: serde_json::Value = serde_json::from_slice(&bytes).expect("one json line");
    assert_eq!(line["message"], "target connection failed", "{line}");
    assert_eq!(line["error_kind"], "io", "{line}");
    assert_eq!(line["span"]["name"], "tool_dispatch", "{line}");
    assert_eq!(line["span"]["request_id"], "req-1", "{line}");
    assert_eq!(line["span"]["tool"], "run_query", "{line}");
    assert_eq!(line["span"]["server"], "local", "{line}");
    assert_eq!(line["span"]["db"], "app", "{line}");
}

#[test]
fn caller_data_stays_off_under_every_rust_log() {
    for rust_log in [
        "trace",
        "sqlparser::parser=trace",
        "sqlx::postgres::notice=trace",
        "[tool_dispatch]=trace",
    ] {
        let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
        let sink = buf.clone();
        let subscriber =
            super::json_subscriber(env_filter(Some(rust_log)).expect("filter"), move || {
                BufSink(sink.clone())
            });
        tracing::subscriber::with_default(subscriber, || {
            tracing::info_span!("tool_dispatch").in_scope(|| {
                tracing::debug!(target: "sqlparser::parser", "select agent_sql");
                tracing::warn!(target: "sqlx::postgres::notice", "row value agent_sql");
                tracing::info!(target: "audit_stream", "audit-row");
            });
        });
        let out = String::from_utf8(buf.lock().expect("buffer").clone()).expect("utf8");
        assert!(out.contains("audit-row"), "{rust_log}: {out}");
        assert!(!out.contains("agent_sql"), "{rust_log}: {out}");
    }
}

#[test]
fn audit_stream_stays_at_info_under_a_quiet_rust_log() {
    let out = emitted(Some("warn"));
    assert!(out.contains("audit-row"), "{out}");
    assert!(!out.contains("operational-line"), "{out}");
}

/// The JSON lines `emit` produces under `rust_log`.
fn json_lines(rust_log: &str, emit: impl FnOnce()) -> Vec<serde_json::Value> {
    let buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let sink = buf.clone();
    let filter = env_filter(Some(rust_log)).expect("filter");
    let subscriber = super::json_subscriber(filter, move || BufSink(sink.clone()));
    tracing::subscriber::with_default(subscriber, emit);
    let bytes = buf.lock().expect("buffer").clone();
    String::from_utf8(bytes)
        .expect("utf8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect()
}

/// Why boot failed is the last thing a quieted log may lose.
#[test]
fn a_boot_failure_is_logged_with_logging_off() {
    let lines = json_lines("off", || {
        tracing::error!(target: "boot", "gateway failed to start");
        tracing::error!("anything else");
    });
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["message"], "gateway failed to start");
}

/// The event sqlx emits (`sqlx_core::logger`) for a statement its summary
/// holds whole, and for a longer one.
#[test]
fn a_slow_statement_names_the_database_and_drops_the_empty_field() {
    let slow = |summary: &str, statement: &str| {
        tracing::warn!(
            target: "sqlx::query",
            summary,
            db.statement = statement,
            elapsed_secs = 18.2,
            slow_threshold = ?std::time::Duration::from_secs(1),
            "slow statement: execution time exceeded alert threshold"
        );
    };
    let lines = json_lines("info", || {
        slow("UNLISTEN *", "");
        slow(
            "INSERT INTO audit_calls (id, …",
            "\n\nINSERT INTO audit_calls (id, x)\n",
        );
        tracing::warn!("a line of our own");
    });
    let [short, long, own] = lines.as_slice() else {
        panic!("three lines: {lines:?}");
    };
    assert!(short.get("db.statement").is_none(), "{short}");
    assert_eq!(long["db.statement"], "INSERT INTO audit_calls (id, x)");
    for line in [short, long] {
        assert_eq!(line["level"], "WARN", "{line}");
        assert_eq!(line["target"], "sqlx::query", "{line}");
        assert_eq!(line["elapsed_secs"], 18.2, "{line}");
        assert_eq!(line["store"], "gateway", "{line}");
        assert!(line["remedy"].is_string(), "{line}");
        assert!(line["timestamp"].is_string(), "{line}");
    }
    assert!(own.get("store").is_none(), "{own}");
}
