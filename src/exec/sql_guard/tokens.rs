//! Rules read off the lexemes alone. The tree may hold less than the text, or
//! read a word another way; these hold for the text whatever the tree says.
//! They repeat the visitor's answer for text the two read alike.

use super::GuardError;
use super::denylist::denied_function;
use super::error::{Call, Placed};
use super::pg_scan::{Kind, Lexeme};

/// Words that put a name before a parenthesis without calling it: a table and
/// its columns, an alias and its columns, the first CTE and its columns
/// ([`opens_a_cte`] has the others).
const NAMING: &[&str] = &["INTO", "AS", "WITH", "RECURSIVE"];

/// The settings `SHOW` names with more than one word.
const SETTINGS_OF_WORDS: &[&[&str]] = &[
    &["TIME", "ZONE"],
    &["TRANSACTION", "ISOLATION", "LEVEL"],
    &["SESSION", "AUTHORIZATION"],
];

pub(super) fn check_tokens(sql: &str, lexemes: &[Lexeme]) -> Result<(), GuardError> {
    let tokens = tokens(sql, lexemes);
    for (at, lexeme) in lexemes.iter().enumerate() {
        if let Some(name) = denied_call(&tokens, at) {
            // The visitor has refused every call the parser reads as one.
            let call = Placed::at_byte(Call::OrAlias(name), sql, lexeme.start);
            return Err(GuardError::DeniedFunction(call));
        }
        check_clause(&tokens, at)?;
    }
    Ok(())
}

fn tokens<'a>(sql: &'a str, lexemes: &[Lexeme]) -> Vec<Token<'a>> {
    lexemes.iter().map(|l| Token::of(sql, l)).collect()
}

/// One statement: whatever follows a `;` is another. Postgres has a `;`
/// inside a statement only in a function's or a rule's definition, which the
/// guard refuses anyway.
pub(super) fn check_single(sql: &str, lexemes: &[Lexeme]) -> Result<(), GuardError> {
    let mut starts = Vec::new();
    let mut within = false;
    for lexeme in lexemes {
        if lexeme.kind != Kind::Symbols {
            if !within {
                starts.push(lexeme.start);
            }
            within = true;
            continue;
        }
        for (at, symbol) in sql[lexeme.start..lexeme.end].bytes().enumerate() {
            if symbol != b';' && !within {
                starts.push(lexeme.start + at);
            }
            within = symbol != b';';
        }
    }
    match starts[..] {
        [] => Err(GuardError::Empty),
        [_] => Ok(()),
        [_, second, ..] => {
            let count = Placed::at_byte(starts.len(), sql, second);
            Err(GuardError::MultiStatement(count))
        }
    }
}

/// The whole statement is `SHOW` and one setting; `ALL` has the shape of one.
/// The parser keeps the words after `SHOW` and drops any other token.
pub(super) fn check_show(sql: &str, lexemes: &[Lexeme]) -> Result<(), GuardError> {
    let mut statement = tokens(sql, lexemes);
    statement
        .retain(|token| !matches!(token, Token::Symbols(run) if run.trim_matches(';').is_empty()));
    let setting = match statement.as_slice() {
        [show, setting @ ..] if show.is("SHOW") => setting,
        _ => return Err(GuardError::NotAllowed("SHOW")),
    };
    let of_words = SETTINGS_OF_WORDS.iter().any(|words| {
        words.len() == setting.len()
            && words
                .iter()
                .zip(setting)
                .all(|(word, token)| token.is(word))
    });
    if of_words || are_names(setting, ".") {
        return Ok(());
    }
    Err(GuardError::NotAllowed("SHOW"))
}

/// One name or more, with `between` between them and nothing else.
fn are_names(tokens: &[Token<'_>], between: &str) -> bool {
    tokens.len() % 2 == 1
        && tokens.iter().enumerate().all(|(at, token)| match at % 2 {
            0 => token.name().is_some(),
            _ => *token == Token::Symbols(between),
        })
}

/// A lexeme with what the rules compare: its text, unquoted.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Quoted(String),
    Symbols(&'a str),
    /// A literal or a parameter.
    Value,
}

impl<'a> Token<'a> {
    fn of(sql: &'a str, lexeme: &Lexeme) -> Self {
        let text = &sql[lexeme.start..lexeme.end];
        match lexeme.kind {
            Kind::Word => Self::Word(text),
            Kind::QuotedIdent => Self::Quoted(unquoted(text)),
            Kind::Symbols => Self::Symbols(text),
            Kind::Str | Kind::Number | Kind::Param => Self::Value,
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Word(name) => Some(name),
            Self::Quoted(name) => Some(name),
            Self::Symbols(_) | Self::Value => None,
        }
    }

    fn is(&self, keyword: &str) -> bool {
        matches!(self, Self::Word(word) if word.eq_ignore_ascii_case(keyword))
    }
}

/// What a quoted identifier names.
fn unquoted(text: &str) -> String {
    let inner = text.strip_prefix('"').and_then(|t| t.strip_suffix('"'));
    inner.unwrap_or(text).replace("\"\"", "\"")
}

/// The word `at` is one of `keywords`. Out of range is none.
fn is_any(tokens: &[Token<'_>], at: Option<usize>, keywords: &[&str]) -> bool {
    at.and_then(|at| tokens.get(at))
        .is_some_and(|token| keywords.iter().any(|keyword| token.is(keyword)))
}

/// The denylist entry the call at `at` falls under: a denied name before an
/// opening parenthesis is a call, unless the word before the (qualified) name
/// or what follows says it names something else.
fn denied_call(tokens: &[Token<'_>], at: usize) -> Option<&'static str> {
    let denied = tokens[at].name().and_then(denied_function)?;
    let after = &tokens[at + 1..];
    let called = matches!(after.first(), Some(Token::Symbols(s)) if s.starts_with('('));
    let naming = is_any(tokens, before_qualified(tokens, at), NAMING) || opens_a_cte(after);
    (called && !naming).then_some(denied)
}

/// What follows a name is a CTE's columns and its query: `(a, b) AS (SELECT …`,
/// with or without `[NOT] MATERIALIZED`.
///
/// No call is followed by that. `f(a) AS (…)` and `f(a) AS alias (…)` are calls
/// in a `FROM`, but with a list of column definitions there: it starts with a
/// name, which SELECT and WITH, both reserved, never are, and then a type, which
/// never starts with a parenthesis, as what follows VALUES does.
fn opens_a_cte(after_name: &[Token<'_>]) -> bool {
    let [Token::Symbols("("), rest @ ..] = after_name else {
        return false;
    };
    let close = rest.iter().position(|token| *token == Token::Symbols(")"));
    let Some((columns, [_, rest @ ..])) = close.map(|close| rest.split_at(close)) else {
        return false;
    };
    let query = match rest {
        [a, n, m, query @ ..] if a.is("AS") && n.is("NOT") && m.is("MATERIALIZED") => query,
        [a, m, query @ ..] if a.is("AS") && m.is("MATERIALIZED") => query,
        [a, query @ ..] if a.is("AS") => query,
        _ => return false,
    };
    let [Token::Symbols(open), first, rest @ ..] = query else {
        return false;
    };
    let a_row = matches!(rest.first(), Some(Token::Symbols(row)) if row.starts_with('('));
    open.bytes().all(|symbol| symbol == b'(')
        && (first.is("SELECT") || first.is("WITH") || (first.is("VALUES") && a_row))
        && are_names(columns, ",")
}

/// The token before `a.b.name`, for the `name` at `at`.
fn before_qualified(tokens: &[Token<'_>], mut at: usize) -> Option<usize> {
    while at >= 2 && tokens[at - 1] == Token::Symbols(".") && tokens[at - 2].name().is_some() {
        at -= 2;
    }
    at.checked_sub(1)
}

/// The `FOR` at `at` stands directly in the parentheses of `substring(…)` or
/// `overlay(…)`, where it takes a length. A subquery there has its own.
fn in_length_syntax(tokens: &[Token<'_>], at: usize) -> bool {
    let mut closed = 0usize;
    for i in (0..at).rev() {
        let Token::Symbols(run) = &tokens[i] else {
            continue;
        };
        for (position, symbol) in run.bytes().enumerate().rev() {
            match symbol {
                b')' => closed += 1,
                b'(' if closed > 0 => closed -= 1,
                // Only a run's first symbol follows a word.
                b'(' => {
                    let word = i.checked_sub(1).filter(|_| position == 0);
                    return is_any(tokens, word, &["SUBSTRING", "OVERLAY"]);
                }
                _ => {}
            }
        }
    }
    false
}

/// A locking clause, or an `INTO` that is neither `INSERT INTO` nor a label.
fn check_clause(tokens: &[Token<'_>], at: usize) -> Result<(), GuardError> {
    let next = |n: usize, keywords: &[&str]| is_any(tokens, Some(at + n), keywords);
    let locks = next(1, &["UPDATE", "SHARE"])
        || (next(1, &["NO"]) && next(2, &["KEY"]))
        || (next(1, &["KEY"]) && next(2, &["SHARE"]));
    if tokens[at].is("FOR") && locks && !in_length_syntax(tokens, at) {
        return Err(GuardError::Locking);
    }
    let before = at.checked_sub(1);
    let label = is_any(tokens, before, &["AS", "INSERT"])
        || matches!(before.map(|b| &tokens[b]), Some(Token::Symbols(s)) if s.ends_with('.'));
    if tokens[at].is("INTO") && !label {
        return Err(GuardError::SelectInto);
    }
    Ok(())
}
