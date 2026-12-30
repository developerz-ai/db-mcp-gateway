//! `run_query` unit tests: the indeterminate-write note and the Redis,
//! Mongo and SQL gates at the tool edge.

use super::result::note_indeterminate_write;
use super::*;
use crate::audit::intent::WRITE_MAY_HAVE_COMMITTED;
use crate::exec::ExecResult;
use crate::exec::answer_memory::{AnswerBudget, MIN_ANSWER_MEMORY_BYTES};
use crate::tools::audit_dispatch::{OutcomeCode, Reply, error_outcome};

#[test]
fn a_timed_out_write_says_it_may_have_committed() {
    let mut outcome = error_outcome(OutcomeCode::Timeout, ERROR_MESSAGES.timeout);
    note_indeterminate_write(&mut outcome, false);
    let message = outcome.error_message.unwrap_or_default();
    assert!(message.contains(WRITE_MAY_HAVE_COMMITTED), "{message}");
}

#[test]
fn a_cancelled_write_says_it_may_have_committed() {
    let mut outcome = error_outcome(OutcomeCode::Cancelled, "query was cancelled on the server");
    note_indeterminate_write(&mut outcome, false);
    let message = outcome.error_message.unwrap_or_default();
    assert!(message.contains(WRITE_MAY_HAVE_COMMITTED), "{message}");
}

#[test]
fn a_rejected_write_is_not_called_indeterminate() {
    let mut outcome = error_outcome(OutcomeCode::SyntaxError, ERROR_MESSAGES.sql_rejected);
    note_indeterminate_write(&mut outcome, false);
    assert_eq!(
        outcome.error_message.as_deref(),
        Some(ERROR_MESSAGES.sql_rejected)
    );
}

/// Without memory for its rows a write is a success that says not to send it
/// again. A dry run says that it was rolled back, and is no read to be refused
/// and sent again either: that would advance its sequences once more.
#[tokio::test]
async fn a_dry_run_without_memory_is_not_told_that_it_ran() {
    let answer = async |dry_run| {
        let budget = AnswerBudget::new(MIN_ANSWER_MEMORY_BYTES);
        let memory = budget.call(&budget.share());
        let others = budget.call(&budget.share());
        others.hold(usize::MAX).expect("one full answer fits");
        memory.hold(usize::MAX).expect("and so does another");
        let third = budget.call(&budget.share());
        assert!(third.hold(usize::MAX).is_err(), "no room for a third");
        let result = ExecResult {
            columns: vec!["note".into()],
            column_types: Vec::new(),
            rows: Vec::new(),
            truncated: true,
            elapsed_ms: 1,
            rows_affected: Some(1),
        };
        let shaping = RowShaping {
            limit: RowLimit {
                effective: 10,
                asked: 10,
            },
            caps: ByteCaps::default(),
            kind: ServerKind::Postgres,
        };
        let id = Value::from(1);
        third
            .scope(async move {
                let sent = Sent {
                    access: Access::ReadWrite,
                    dry_run,
                    timeout_ms: None,
                    started: Instant::now(),
                };
                ended(id, Ok(result), shaping, sent)
            })
            .await
    };
    for (dry_run, code, says) in [
        (true, OutcomeCode::DryRun, "the statement was rolled back"),
        (false, OutcomeCode::Success, "the statement ran, once"),
    ] {
        let answered = answer(dry_run).await;
        assert_eq!(answered.code, code);
        let Reply::Response(response) = answered.reply else {
            panic!("an answer: {:?}", answered.reply);
        };
        let response = serde_json::to_string(&response).expect("serializes");
        assert!(response.contains(says), "{response}");
    }
}

#[test]
fn a_dry_run_write_is_never_called_indeterminate() {
    // A dry_run rolls the transaction back (exec/pg/run.rs), so even a
    // cut-off one cannot have committed anything.
    let mut outcome = error_outcome(OutcomeCode::Timeout, ERROR_MESSAGES.timeout);
    note_indeterminate_write(&mut outcome, true);
    assert_eq!(
        outcome.error_message.as_deref(),
        Some(ERROR_MESSAGES.timeout)
    );
}

#[test]
fn a_malformed_redis_argv_is_invalid_arguments() {
    for argv in ["GET k", "[]", r#"["GET", {"k": 1}]"#, r#"["SCAN"]"#] {
        let outcome = *redis_access(Value::from(1), argv).expect_err(argv);
        assert_eq!(outcome.code, OutcomeCode::InvalidArguments, "{argv}");
    }
}

#[test]
fn a_refused_redis_command_is_forbidden_sql_naming_it() {
    let outcome = *redis_access(Value::from(1), r#"["set","k","v"]"#).expect_err("SET");
    assert_eq!(outcome.code, OutcomeCode::ForbiddenSql);
    let message = outcome.error_message.unwrap_or_default();
    assert!(message.contains("`set`"), "{message}");
    assert!(message.contains("read-only allowlist"), "{message}");
}

#[test]
fn an_allowed_redis_command_reads() {
    assert_eq!(
        redis_access(Value::from(1), r#"["hgetall","user:1"]"#).ok(),
        Some(Access::ReadOnly)
    );
}

#[test]
fn a_malformed_mongo_command_is_invalid_arguments() {
    for command in ["{\"find\": ", "[]", "{}", "\"find\""] {
        let outcome = *mongo_access(Value::from(1), command).expect_err(command);
        assert_eq!(outcome.code, OutcomeCode::InvalidArguments, "{command}");
    }
}

#[test]
fn an_allowed_mongo_command_reads() {
    assert_eq!(
        mongo_access(Value::from(1), r#"{"find": "users"}"#).ok(),
        Some(Access::ReadOnly)
    );
}

#[test]
fn a_mongo_write_is_forbidden_sql_at_the_edge() {
    let command = r#"{"insert": "users", "documents": [{"name": "test"}]}"#;
    let outcome = *mongo_access(Value::from(1), command).expect_err("MongoDB is read-only");
    assert_eq!(outcome.code, OutcomeCode::ForbiddenSql);
    let message = outcome.error_message.unwrap_or_default();
    assert!(message.contains("mongo command `insert`"), "{message}");
}

#[tokio::test]
async fn an_unparseable_statement_carries_its_location() {
    let outcome = *statement_access("alice", "SELECT 1\nFROM t WHERE = = 1", false)
        .await
        .expect_err("parse");
    assert_eq!(outcome.code, OutcomeCode::ForbiddenSql);
    let Reply::Unparsed(location) = outcome.reply else {
        panic!("no location: {:?}", outcome.reply);
    };
    assert_eq!(location.line, 2);
    let refused = *statement_access("alice", "DROP TABLE t", false)
        .await
        .expect_err("DROP");
    assert!(
        matches!(refused.reply, Reply::ToolError),
        "{:?}",
        refused.reply
    );
}
