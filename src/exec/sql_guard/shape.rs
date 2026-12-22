//! Top-level statement-shape check: which statement families the guard
//! admits at all under a given [`Access`].

use sqlparser::ast::{OnInsert, Statement, UtilityOption};

use super::{Access, GuardError};

/// Whether `stmt` is a statement type the guard admits at all under `access`.
/// The substructure — nested writes, locking clauses, `SELECT INTO`, denied
/// functions — is enforced by `GuardVisitor` afterwards. Explains have been
/// unwrapped ([`unwrap_explain`]); `opens_with` is the word the refusal reports.
pub(super) fn check_statement_shape(
    stmt: &Statement,
    access: Access,
    opens_with: &'static str,
) -> Result<(), GuardError> {
    match (stmt, access) {
        (Statement::Query(_), _) => Ok(()),
        // Reads one setting, as `current_setting` does, or `ALL`: no function
        // runs, no lock is taken, nothing changes, and Postgres holds back a
        // setting the role may not see. What may follow the word is `tokens`' to check.
        (Statement::ShowVariable { .. }, _) => Ok(()),
        // Data writes are admitted under ReadWrite; the visitor still walks
        // their read positions for denied functions and writable-CTE hazards.
        // The ON clause is checked here so an unrecognised `OnInsert` variant
        // (added in a future sqlparser bump) is denied by default rather than
        // waved through with its inner fields un-inspected.
        (Statement::Insert(insert), Access::ReadWrite) => check_on_insert(insert.on.as_ref()),
        (Statement::Update(_) | Statement::Delete(_), Access::ReadWrite) => Ok(()),
        _ => Err(GuardError::NotAllowed(opens_with)),
    }
}

/// Deny-by-default match on the ON clause of an `INSERT` — the two shapes the
/// guard understands are walked normally by the visitor; anything else (an
/// `OnInsert` variant added in a future sqlparser bump) is rejected so its
/// inner fields cannot slip past unexamined.
fn check_on_insert(on: Option<&OnInsert>) -> Result<(), GuardError> {
    match on {
        None => Ok(()),
        Some(OnInsert::DuplicateKeyUpdate(_) | OnInsert::OnConflict(_)) => Ok(()),
        _ => Err(GuardError::Unreadable("this ON clause")),
    }
}

/// `statement` without its `EXPLAIN` wrappers, so shape and visitor operate on
/// the statement they are about. `explained`: the gateway will add one itself.
///
/// `ANALYZE`, in either spelling, executes the wrapped statement, so it is
/// refused whatever that is; only what the caller, at its `access`, is told
/// differs.
pub(super) fn unwrap_explain<'s>(
    mut statement: &'s Statement,
    (access, mut explained): (Access, bool),
    opens_with: &'static str,
) -> Result<&'s Statement, GuardError> {
    let mut analyzed = false;
    while let Statement::Explain {
        analyze,
        options,
        statement: wrapped,
        ..
    } = statement
    {
        explained = true;
        analyzed |= explain_analyzes(*analyze, options.as_deref());
        statement = wrapped;
    }
    // Postgres has no plan for one: a syntax error there.
    if explained && matches!(statement, Statement::ShowVariable { .. }) {
        return Err(GuardError::ExplainShow);
    }
    if !analyzed {
        return Ok(statement);
    }
    // What this caller may not run is told so: without ANALYZE it would be
    // refused too. The rest is told how to get its plan.
    check_statement_shape(statement, access, opens_with)?;
    Err(match required_access(statement) {
        Access::ReadOnly => GuardError::ExplainAnalyze,
        Access::ReadWrite => GuardError::ExplainAnalyzeWrite,
    })
}

/// Whether an `EXPLAIN` carries `ANALYZE` — i.e. whether Postgres will actually
/// *run* the statement instead of only planning it.
///
/// Postgres accepts the flag two ways and sqlparser models them differently:
/// the bare keyword form (`EXPLAIN ANALYZE …`) sets `analyze`, while the
/// parenthesised form (`EXPLAIN (ANALYZE, FORMAT JSON) …`) leaves `analyze`
/// false and lands the flag in `options`. Both execute; both must be caught.
///
/// Postgres also accepts the British spelling `ANALYSE` for the option, so
/// both names match.
///
/// An explicit `(ANALYZE false)` is rejected too: the guard does not interpret
/// option arguments, and there is no reason to write that form.
fn explain_analyzes(analyze: bool, options: Option<&[UtilityOption]>) -> bool {
    analyze
        || options.is_some_and(|opts| {
            opts.iter().any(|opt| {
                let name = &opt.name.value;
                name.eq_ignore_ascii_case("analyze") || name.eq_ignore_ascii_case("analyse")
            })
        })
}

/// A query or a `SHOW` reads; every other admitted shape is a data write.
pub(super) fn required_access(stmt: &Statement) -> Access {
    match stmt {
        Statement::Query(_) | Statement::ShowVariable { .. } => Access::ReadOnly,
        _ => Access::ReadWrite,
    }
}
