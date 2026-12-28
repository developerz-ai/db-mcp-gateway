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

use super::advice::scan::{Kind, scan};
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
pub(super) fn name_at(sqlstate: &str, sql: &str, position: usize) -> Option<String> {
    let Held::Name { text, cast } = held_at(sql, position) else {
        return None;
    };
    let named = !cast || COLUMN_REFERENCE.contains(&sqlstate);
    (named && text.chars().count() <= MAX_NAME_CHARS).then_some(text)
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
    match held_at(sql, at) {
        Held::Name { cast: true, .. } | Held::Unknown => None,
        Held::Name { .. } | Held::Other => hint,
    }
}

/// `sql` from its 1-based character `position` on.
fn from(sql: &str, position: usize) -> Option<&str> {
    let (start, _) = sql.char_indices().nth(position.checked_sub(1)?)?;
    Some(&sql[start..])
}

/// The operator at the 1-based character `position`: a comment can start right
/// behind it, with the characters of one.
fn operator_at(sql: &str, position: usize) -> Option<String> {
    let mut end = 0;
    let operator = scan(from(sql, position)?).map_while(|token| match token.kind {
        Kind::Symbol(c) if token.at == end && "+-*/<>=~!@#%^&|`?".contains(c) => {
            end = token.end;
            Some(c)
        }
        _ => None,
    });
    let operator: String = operator.collect();
    (!operator.is_empty()).then_some(operator)
}

/// What a statement holds at one place.
#[derive(Debug, PartialEq, Eq)]
enum Held {
    /// A name, qualified or not, each part as it is written there and nothing
    /// of what stands between them, and whether it is cast to another type.
    Name { text: String, cast: bool },
    /// A name that is not certain to be read as Postgres reads it: nothing is
    /// told of it.
    Unknown,
    /// No name: an operator, a literal, or nothing.
    Other,
}

/// What `sql` holds from the 1-based character `position` on, by the rules the
/// advice reads it by: a name it takes for another is not told by either.
fn held_at(sql: &str, position: usize) -> Held {
    let rest = from(sql, position).unwrap_or_default();
    let mut tokens = scan(rest).peekable();
    let mut text = match tokens.next() {
        Some(token) if token.name().is_some() => rest[token.at..token.end].to_owned(),
        Some(token) if token.kind == Kind::Unknown => return Held::Unknown,
        _ => return Held::Other,
    };
    while tokens.next_if(|token| token.is_symbol('.')).is_some() {
        match tokens.next_if(|token| !matches!(token.kind, Kind::Symbol(_))) {
            Some(part) if part.name().is_some() => {
                text.push('.');
                text.push_str(&rest[part.at..part.end]);
            }
            Some(_) => return Held::Unknown,
            // `o.*`
            None => break,
        }
    }
    let cast = tokens.next().is_some_and(|token| token.is_symbol(':'));
    Held::Name {
        cast: cast || text.eq_ignore_ascii_case("cast"),
        text,
    }
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "redact_proptests.rs"]
mod proptests;
