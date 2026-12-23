//! Unit tests for the statement budget a `describe_schema` call shares, and
//! for a second read that fails.

use super::*;

/// The catalog read and the schema list share one budget: the second read
/// gets what the first left, and none left is a timeout.
#[test]
fn the_schema_list_gets_what_the_catalog_read_left() {
    assert_eq!(remaining_budget(Some(1_000), 300).ok(), Some(700));
    assert_eq!(remaining_budget(None, 0).ok(), Some(30_000));
    assert_eq!(remaining_budget(Some(90_000), 5_000).ok(), Some(25_000));
    assert!(matches!(
        remaining_budget(Some(1_000), 1_000),
        Err(ExecError::Timeout)
    ));
    assert!(matches!(
        remaining_budget(Some(1_000), u64::MAX),
        Err(ExecError::Timeout)
    ));
}

/// The tables are read by then, and stay an answer without the schemas. Who
/// cancels means the call.
#[test]
fn only_a_cancellation_of_the_schema_list_ends_the_call() {
    for failed in [
        ExecError::Timeout,
        ExecError::Connection,
        ExecError::Unavailable,
        ExecError::Sql,
    ] {
        let without = names_in(Err(failed), Uuid::nil());
        assert!(matches!(without, Ok(None)), "{without:?}");
    }
    let cancelled = names_in(Err(ExecError::Cancelled), Uuid::nil());
    assert!(matches!(cancelled, Err(ExecError::Cancelled)));
}

/// Nothing in the answer says that `schemas` is cut, so a cut list is none.
#[test]
fn schemas_that_were_cut_are_not_given_as_all_there_are() {
    let listed = |truncated| {
        let result = ExecResult {
            columns: vec!["schema".into()],
            column_types: Vec::new(),
            rows: vec![vec!["public".into()]],
            truncated,
            elapsed_ms: 0,
            rows_affected: None,
        };
        names_in(Ok(result), Uuid::nil()).expect("not cancelled")
    };
    assert_eq!(listed(false), Some(vec!["public".to_owned()]));
    assert_eq!(listed(true), None);
}
