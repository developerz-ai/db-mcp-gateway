//! The text kept for a statement the target refused.
//!
//! The server's own message is not read, but for the types some of them name
//! (see `given`), which no message here repeats. It can carry row data in any
//! position — quoted (`relation "alice@example.com" does not exist`, from a
//! column cast to `regclass`), unquoted (the bytes of an encoding error, the
//! text of a `RAISE EXCEPTION`) — and what is kept here is what the agent
//! reads *and* what the audit row and its sinks store. Even keeping only
//! the server words the statement also spells would answer "does a row hold
//! this text?". So the sentence is the gateway's, chosen by SQLSTATE, and
//! the one name added is cut out of the submitted SQL at the offset the
//! parser reported: a typo'd table is still named, in the caller's own
//! spelling, and an error raised while rows were being read names nothing.

use super::wording::wording;

/// Longest name kept; a longer one is not named at all.
const MAX_NAME_CHARS: usize = 128;

/// The message for `sqlstate`, raised by the server function `raised_by`: the
/// gateway's wording, then — for a parse or analysis diagnostic only — the
/// identifier or operator `sql` holds at `position`, the server's 1-based
/// character offset into it: `relation does not exist: Usres`.
pub(super) fn rejection_message(
    sqlstate: &str,
    raised_by: Option<&str>,
    position: Option<usize>,
    sql: &str,
) -> String {
    let text = wording(sqlstate, raised_by);
    let name = position
        .filter(|_| is_parser_diagnostic(sqlstate))
        .and_then(|at| match raised_by {
            Some("op_error") => name_at(sqlstate, sql, at).or_else(|| operator_at(sql, at)),
            _ => name_at(sqlstate, sql, at),
        });
    match name {
        Some(name) => format!("{text}: {name}"),
        None => text.to_string(),
    }
}

/// Class `42` (syntax error or access rule violation) is where the parser
/// and the analyser report a name they took from the statement. Every other
/// class is raised while the statement runs, over data.
fn is_parser_diagnostic(sqlstate: &str) -> bool {
    sqlstate.starts_with("42")
}

/// SQLSTATEs raised only while resolving a column reference, which a
/// catalog lookup over row data (`col::regclass`) never raises.
const COLUMN_REFERENCE: &[&str] = &["42702", "42703"];

/// The identifier the caller typed at `position`, unless it is the operand
/// of a cast: `email::regclass` looks its relation up from row data, so a
/// position on that expression points at no name the caller chose.
pub(super) fn name_at<'s>(sqlstate: &str, sql: &'s str, position: usize) -> Option<&'s str> {
    let (name, after) = identifier_at(sql, position)?;
    let named = !is_cast(name, after) || COLUMN_REFERENCE.contains(&sqlstate);
    (named && name.chars().count() <= MAX_NAME_CHARS).then_some(name)
}

/// The server's hint, when it can only be about the statement: a parse or
/// analysis diagnostic (class `42`) located in the caller's statement, not
/// on a cast operand. Those hints name statement objects and fixed advice
/// (`No function matches the given name and argument types.`); a hint
/// raised at run time, over data, has no position and is dropped. A column
/// diagnostic's hint is dropped too: Postgres picks the column it suggests
/// from the whole relation, column grants aside — `near_misses` is the
/// privilege-filtered answer.
pub(super) fn safe_hint<'h>(
    sqlstate: &str,
    position: Option<usize>,
    sql: &str,
    hint: Option<&'h str>,
) -> Option<&'h str> {
    if COLUMN_REFERENCE.contains(&sqlstate) {
        return None;
    }
    let at = position.filter(|_| is_parser_diagnostic(sqlstate))?;
    let on_cast = identifier_at(sql, at).is_some_and(|(name, after)| is_cast(name, after));
    if on_cast { None } else { hint }
}

/// The operator starting at the 1-based character `position`.
fn operator_at(sql: &str, position: usize) -> Option<&str> {
    let (start, _) = sql.char_indices().nth(position.checked_sub(1)?)?;
    let rest = &sql[start..];
    let symbol = |c: char| "+-*/<>=~!@#%^&|`?".contains(c);
    let len = rest.find(|c| !symbol(c)).unwrap_or(rest.len());
    (len > 0).then(|| &rest[..len])
}

/// The (possibly qualified) identifier starting at the 1-based character
/// `position`, and the text after it.
fn identifier_at(sql: &str, position: usize) -> Option<(&str, &str)> {
    let (start, _) = sql.char_indices().nth(position.checked_sub(1)?)?;
    let rest = &sql[start..];
    let mut len = part_len(rest)?;
    while let Some(next) = rest[len..].strip_prefix('.').and_then(part_len) {
        len += 1 + next;
    }
    Some(rest.split_at(len))
}

fn is_cast(name: &str, after: &str) -> bool {
    name.eq_ignore_ascii_case("cast") || after.trim_start().starts_with("::")
}

/// Byte length of the identifier `text` starts with — bare, or double-quoted
/// with `""` for a quote inside — if it starts with one.
fn part_len(text: &str) -> Option<usize> {
    let Some(quoted) = text.strip_prefix('"') else {
        let first = text.chars().next()?;
        let bare = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
        return (first.is_alphabetic() || first == '_')
            .then(|| text.find(|c| !bare(c)).unwrap_or(text.len()));
    };
    let mut quotes = quoted.match_indices('"').map(|(at, _)| at).peekable();
    while let Some(at) = quotes.next() {
        // `""` is one escaped quote, not the end.
        if quotes.next_if_eq(&(at + 1)).is_none() {
            return Some(at + 2);
        }
    }
    None
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "redact_proptests.rs"]
mod proptests;
