//! The types a refused statement gave, read out of the server's message.
//!
//! That message is otherwise never read (see `redact`), for it can hold what a
//! row does. These cannot: each is raised while the statement is parsed, before
//! any row is read, at a place in the caller's own text, and by a function that
//! puts nothing in it but the names of types. Which function it was is the
//! server's word, and its name is not localised as the message is.
//!
//! An operator or a function stands in the message as SQL writes it, whatever
//! the language around it. The other messages are told by their English words;
//! in another language nothing is read out of them.

use super::super::rejection::Given;

/// The types in `message`, of the error `sqlstate` that `raised_by` raised
/// with a position in the caller's statement.
pub(super) fn given(sqlstate: &str, raised_by: Option<&str>, message: &str) -> Option<Given> {
    match (sqlstate, raised_by?) {
        ("42883", "op_error") => operator(message),
        ("42883", "ParseFuncOrColumn") => arguments(message),
        ("42804", "coerce_to_boolean") => {
            let (_, given) = message.split_once("must be type boolean, not type ")?;
            Some(Given::Condition(type_name(given)?))
        }
        ("42804", "transformAssignedExpr") => {
            let (_, types) = message.split_once(" is of type ")?;
            let (column, value) = types.split_once(" but expression is of type ")?;
            Some(Given::Assigned {
                column: type_name(column)?,
                value: type_name(value)?,
            })
        }
        ("42804", "select_common_type") => {
            let types = message.strip_suffix(" cannot be matched")?;
            let (_, types) = types.split_once(" types ")?;
            let (one, other) = types.split_once(" and ")?;
            Some(Given::Unlike(type_name(one)?, type_name(other)?))
        }
        ("42846", "transformTypeCast") => {
            let types = message.strip_prefix("cannot cast type ")?;
            let (from, to) = types.split_once(" to ")?;
            Some(Given::Cast {
                from: type_name(from)?,
                to: type_name(to)?,
            })
        }
        _ => None,
    }
}

/// `operator does not exist: character varying = bigint`.
fn operator(message: &str) -> Option<Given> {
    let (_, signature) = message.split_once(": ")?;
    let is_symbol = |word: &str| word.chars().all(|c| "+-*/<>=~!@#%^&|`?".contains(c));
    let words: Vec<&str> = signature.split_whitespace().collect();
    let at = words.iter().position(|word| is_symbol(word))?;
    let left = words[..at].join(" ");
    Some(Given::Operator {
        left: if left.is_empty() {
            None
        } else {
            Some(type_name(&left)?)
        },
        symbol: words[at].to_owned(),
        right: type_name(&words[at + 1..].join(" "))?,
    })
}

/// `function round(double precision, integer) does not exist`.
fn arguments(message: &str) -> Option<Given> {
    let (_, listed) = message.split_once('(')?;
    let (listed, _) = listed.rsplit_once(')')?;
    let listed: Option<Vec<String>> = listed.split(", ").map(type_name).collect();
    Some(Given::Arguments(listed?))
}

/// `name`, if it is one of a type a caller could write: `double precision`,
/// `app.status[]`. A name in quotes can hold anything, and is not taken.
fn type_name(name: &str) -> Option<String> {
    let of_one = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | ' ' | '[' | ']');
    (!name.is_empty() && name.chars().all(of_one)).then(|| name.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As Postgres 15 and 18 word them.
    #[test]
    fn the_types_are_read_as_the_server_names_them() {
        let operator = |left: Option<&str>, symbol: &str, right: &str| Given::Operator {
            left: left.map(str::to_owned),
            symbol: symbol.to_owned(),
            right: right.to_owned(),
        };
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        for (sqlstate, raised_by, message, want) in [
            (
                "42883",
                "op_error",
                "operator does not exist: character varying = bigint",
                operator(Some("character varying"), "=", "bigint"),
            ),
            (
                "42883",
                "op_error",
                "Operator existiert nicht: app.mood[] ~~* unknown",
                operator(Some("app.mood[]"), "~~*", "unknown"),
            ),
            (
                "42883",
                "op_error",
                "operator does not exist: - text",
                operator(None, "-", "text"),
            ),
            (
                "42883",
                "ParseFuncOrColumn",
                "function pg_catalog.extract(unknown, timestamp without time zone) does not exist",
                Given::Arguments(owned(&["unknown", "timestamp without time zone"])),
            ),
            (
                "42804",
                "select_common_type",
                "COALESCE types integer and text cannot be matched",
                Given::Unlike("integer".to_owned(), "text".to_owned()),
            ),
            (
                "42804",
                "coerce_to_boolean",
                "argument of WHERE must be type boolean, not type integer",
                Given::Condition("integer".to_owned()),
            ),
            (
                "42804",
                "transformAssignedExpr",
                "column \"n\" is of type integer but expression is of type text",
                Given::Assigned {
                    column: "integer".to_owned(),
                    value: "text".to_owned(),
                },
            ),
            (
                "42846",
                "transformTypeCast",
                "cannot cast type jsonb to timestamp with time zone",
                Given::Cast {
                    from: "jsonb".to_owned(),
                    to: "timestamp with time zone".to_owned(),
                },
            ),
        ] {
            assert_eq!(given(sqlstate, Some(raised_by), message), Some(want));
        }
    }

    /// Of any other function a message can hold what a row does, and of these
    /// a name in quotes is no plain type's.
    #[test]
    fn nothing_else_is_read() {
        for (sqlstate, raised_by, message) in [
            ("42883", "regprocin", "function \"alice\" does not exist"),
            ("42883", "op_error", "no colon in it"),
            (
                "42883",
                "op_error",
                "operator does not exist: \"a=b\" = text",
            ),
            ("42883", "ParseFuncOrColumn", "function f() does not exist"),
            (
                "42804",
                "exec_stmt_return",
                "types a and b cannot be matched",
            ),
            ("P0001", "op_error", "operator does not exist: a = b"),
        ] {
            assert_eq!(given(sqlstate, Some(raised_by), message), None, "{message}");
        }
        assert_eq!(given("42883", None, "operator does not exist: a = b"), None);
    }
}
