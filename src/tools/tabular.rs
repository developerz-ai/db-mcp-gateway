//! The plain `{columns, rows, truncated, elapsed_ms}` success shape shared by
//! the introspection tools, and the sized row result of `run_query` /
//! `sample_table`: the same shape plus the [`caps::Sizing`] fields.

pub(super) mod caps;
pub(super) mod columns;

use serde::Serialize;
use serde_json::Value;

use crate::config::ServerKind;
use crate::exec::ExecResult;
use crate::exec::answer_memory::AnswerMemory;
use crate::mcp::answer::AnswerText;

use caps::{ByteCaps, Effect, RowLimit, Sizing};

use super::DATA_NOTICE;
use super::audit_dispatch::{
    Outcome, OutcomeCode, error_outcome, no_memory, result_digest, success_outcome, written_outcome,
};

#[derive(Debug, Serialize)]
struct TabularPayload<'a> {
    columns: &'a [String],
    rows: &'a [Vec<Value>],
    truncated: bool,
    elapsed_ms: u64,
}

/// Success outcome carrying `rows` (already filtered by the caller) under
/// `result`'s columns, truncation flag and timing.
pub(super) fn tabular_outcome(id: Value, result: &ExecResult, rows: &[Vec<Value>]) -> Outcome {
    let payload = TabularPayload {
        columns: &result.columns,
        rows,
        truncated: result.truncated,
        elapsed_ms: result.elapsed_ms,
    };
    let Ok(text) = serde_json::to_string(&payload) else {
        return error_outcome(OutcomeCode::Internal, "failed to serialize result");
    };
    result_digest::record(rows);
    success_outcome(
        id,
        text,
        Some(i64::try_from(result.elapsed_ms).unwrap_or(i64::MAX)),
        Some(i64::try_from(rows.len()).unwrap_or(i64::MAX)),
        Some(result.truncated),
    )
}

/// How a row result is sized: the row limit it ran under, the caller's
/// byte caps, and the server kind its paging hint speaks for.
#[derive(Debug, Clone, Copy)]
pub(super) struct RowShaping {
    pub limit: RowLimit,
    pub caps: ByteCaps,
    pub kind: ServerKind,
}

#[derive(Debug, Serialize)]
struct RowsPayload<'a, E> {
    /// Absent without rows: column names alone are the caller's own `SELECT`
    /// list, or the table's.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_notice: Option<&'static str>,
    columns: &'a [String],
    /// The type of each column, beside `columns`; absent on a backend with
    /// no type info.
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    column_types: &'a [String],
    /// Always empty here: [`with_rows`] puts them in.
    rows: [(); 0],
    #[serde(flatten)]
    sizing: &'a Sizing,
    elapsed_ms: u64,
    #[serde(flatten)]
    extra: E,
}

/// Success outcome for a row result sized by `shaping`, with the tool's own
/// `extra` fields beside the shared ones. A read is refused when there is no
/// memory for its answer. A write, rolled back or not, answers without its
/// rows: it must not read as failed, and to run it again is not free of
/// effects.
pub(super) fn rows_outcome<E: Serialize>(
    id: Value,
    result: ExecResult,
    shaping: RowShaping,
    effect: Effect,
    extra: E,
) -> Outcome {
    let read = effect == Effect::Nothing;
    let elapsed_ms = Some(i64::try_from(result.elapsed_ms).unwrap_or(i64::MAX));
    let memory = AnswerMemory::current();
    let refused = memory.as_ref().and_then(AnswerMemory::refused);
    if let Some(full) = refused.filter(|_| read) {
        return no_memory(full, elapsed_ms);
    }
    let shape = |rows, truncated| {
        let RowShaping { limit, caps, kind } = shaping;
        caps::shape(rows, truncated, limit, caps, kind, &result.columns)
    };
    let (mut rows, mut sizing) = shape(result.rows, result.truncated);
    // The rows are held for already, and go as the text grows. The text is the
    // larger of the two when there is much in it to escape.
    if let Some(memory) = &memory
        && let Err(full) = memory.at_least(sizing.json_bytes)
    {
        if read {
            return no_memory(full, elapsed_ms);
        }
        (rows, sizing) = shape(Vec::new(), true);
    }
    sizing.of_a_change(effect);
    sizing.withhold_cursor(shaping.kind, &result.columns, &mut rows);
    let payload = RowsPayload {
        data_notice: (!rows.is_empty()).then_some(DATA_NOTICE),
        columns: &result.columns,
        column_types: &result.column_types,
        rows: [],
        sizing: &sizing,
        elapsed_ms: result.elapsed_ms,
        extra,
    };
    let Ok(around) = serde_json::to_string(&payload) else {
        return error_outcome(OutcomeCode::Internal, "failed to serialize result");
    };
    let row_count = Some(i64::try_from(rows.len()).unwrap_or(i64::MAX));
    let text = with_rows(&around, rows);
    if let Some(memory) = &memory {
        // Never refused: no more than `at_least` made sure of, but for the
        // text around the rows.
        let _ = memory.hold(text.held_bytes());
    }
    written_outcome(id, text, elapsed_ms, row_count, Some(sizing.truncated))
}

/// `around`, a payload whose `rows` are empty, with `rows` in their place.
/// Each row is given back as it is rendered.
fn with_rows(around: &str, rows: Vec<Vec<Value>>) -> AnswerText {
    // Not to be found in a string of the payload, where quotes are escaped.
    const EMPTY_ROWS: &str = "\"rows\":[]";
    let mut text = AnswerText::default();
    let Some((head, tail)) = around.split_once(EMPTY_ROWS) else {
        result_digest::refuse();
        text.push_json(around);
        return text;
    };
    text.push_json(head);
    text.push_json("\"rows\":");
    result_digest::record(&rows);
    text.push_list('[', rows, ']', |text, row| {
        text.push_value(Value::Array(row))
    });
    text.push_json(tail);
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::result_digest::{validate_format, verify};
    use serde_json::{json, value::RawValue};

    #[tokio::test]
    async fn signed_rows_match_streamed_moved_strings_and_capped_cells() {
        let columns = vec!["payload".to_owned()];
        let long = "é\n\t\u{1}\"\\".repeat(5_000);
        let rows = vec![vec![
            json!({"escaped": long, "null": null, "number": 1.125}),
        ]];
        for max_cell_bytes in [None, std::num::NonZeroU32::new(256)] {
            let (rows, _) = caps::shape(
                rows.clone(),
                false,
                RowLimit {
                    effective: 2,
                    asked: 2,
                },
                ByteCaps {
                    max_bytes: None,
                    max_cell_bytes,
                },
                ServerKind::Postgres,
                &columns,
            );
            let mut key = [0; 32];
            getrandom::fill(&mut key).expect("generate a test signing key");
            let request_id = uuid::Uuid::new_v4();
            let mut rendered = None;
            let (_, evidence) = result_digest::run(request_id, Some(("test", &key)), async {
                rendered = Some(with_rows(r#"{"rows":[]}"#, rows));
                success_outcome(Value::Null, "{}".into(), None, None, None)
            })
            .await;
            let evidence = evidence.unwrap().expect("renderer records evidence");
            let tag = validate_format(evidence.columns().1).unwrap();
            let (_, frames) = rendered.unwrap().into_frames();
            let wire: Vec<_> = std::iter::once(b'"')
                .chain(frames.flat_map(|frame| frame.bytes))
                .chain(std::iter::once(b'"'))
                .collect();
            let payload: String = serde_json::from_slice(&wire).unwrap();
            let raw: &RawValue = serde_json::from_str(
                payload
                    .strip_prefix(r#"{"rows":"#)
                    .unwrap()
                    .strip_suffix('}')
                    .unwrap(),
            )
            .unwrap();
            assert!(verify(&request_id, &key, tag, raw));
            assert_eq!(
                raw.get().contains(caps::CELL_MARKER),
                max_cell_bytes.is_some()
            );
        }
    }
}
