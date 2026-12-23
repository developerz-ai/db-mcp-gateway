//! Why the guard refused a statement, and where in it.

use std::fmt;

use sqlparser::tokenizer::Location;

/// A place in the statement: 1-based line and column, as sqlparser counts
/// them. Coordinates only — the parser's message, which quotes the
/// statement, is never kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct SqlLocation {
    pub line: u64,
    pub column: u64,
}

impl SqlLocation {
    /// From sqlparser's location; line `0` marks an empty span, no place.
    pub(super) fn of(location: Location) -> Option<Self> {
        (location.line > 0).then_some(Self {
            line: location.line,
            column: location.column,
        })
    }

    /// The ` at Line: L, Column: C` suffix sqlparser ends a message with.
    pub(super) fn from_message(message: &str) -> Option<Self> {
        let (_, at) = message.rsplit_once(" at Line: ")?;
        let (line, column) = at.split_once(", Column: ")?;
        Self::of(Location::new(line.parse().ok()?, column.parse().ok()?))
    }

    /// Of the byte at `at` in `sql`.
    pub(super) fn of_byte(sql: &str, at: usize) -> Option<Self> {
        let before = sql.get(..at)?;
        let line_start = before.rfind('\n').map_or(0, |newline| newline + 1);
        Some(Self {
            line: before.matches('\n').count() as u64 + 1,
            column: before[line_start..].chars().count() as u64 + 1,
        })
    }

    /// The byte this place is at in `sql`.
    pub(super) fn byte_in(self, sql: &str) -> Option<usize> {
        let line = usize::try_from(self.line).ok()?.checked_sub(1)?;
        let column = usize::try_from(self.column).ok()?.checked_sub(1)?;
        let start = match line.checked_sub(1) {
            None => 0,
            Some(nth) => sql.match_indices('\n').nth(nth)?.0 + 1,
        };
        let (offset, _) = sql[start..].char_indices().nth(column)?;
        Some(start + offset)
    }
}

/// A refused part of the statement, and where it stands when that is known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Placed<T> {
    pub part: T,
    pub at: Option<SqlLocation>,
}

impl<T> Placed<T> {
    pub(super) fn new(part: T, at: Option<SqlLocation>) -> Self {
        Self { part, at }
    }

    /// At the byte `at` of `sql`.
    pub(super) fn at_byte(part: T, sql: &str, at: usize) -> Self {
        Self::new(part, SqlLocation::of_byte(sql, at))
    }
}

/// Why the guard refused a statement. Its text names what was refused, where,
/// why, and what to do instead; it never quotes a literal or a name the
/// caller chose.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuardError {
    /// The parser stopped, at what stands there; `None` when it did not say.
    Parse(Option<Placed<Near>>),
    /// Nested past the parser's own limit.
    TooDeep,
    /// No statement: whitespace, comments and `;` only.
    Empty,
    /// How many statements there are, and where the second one starts.
    MultiStatement(Placed<usize>),
    /// A statement the caller's access never runs, by the word it opens with.
    NotAllowed(&'static str),
    /// A construct whose meaning the guard cannot establish.
    Unreadable(&'static str),
    Locking,
    /// A write inside a query, by its keyword.
    WriteInReadPath(Placed<&'static str>),
    SelectInto,
    /// Of a read, which the explain tool may run.
    ExplainAnalyze,
    /// Of a data write, which nothing may run to see its plan.
    ExplainAnalyzeWrite,
    /// A `SHOW` to be explained.
    ExplainShow,
    UnicodeEscapedIdentifier(Option<SqlLocation>),
    /// Text two lexers read differently, by the way to write it plainly.
    AmbiguousTokens(Placed<&'static str>),
    TooComplex {
        limit: usize,
        what: &'static str,
    },
    /// The parser took more steps than a statement of this length is allowed.
    TooMuchWork {
        limit: usize,
    },
    DeniedRelation(Placed<&'static str>),
    DeniedFunction(Placed<Call>),
}

/// A denied function, by its denylist entry, and how the text calls it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `name(…)`.
    Named(&'static str),
    /// `name(…)` where the parser reads no call: an alias and its columns, or
    /// something Postgres reads another way.
    OrAlias(&'static str),
    /// `x.name`, which Postgres resolves to `name(x)` when `x` has no such
    /// column.
    AfterADot(&'static str),
}

/// What stands where the parser stopped. A keyword or a single symbol holds
/// no data; of anything that could, only the kind is kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Near {
    Keyword(&'static str),
    Symbol(char),
    Name,
    Literal,
    /// A literal, quoted name or comment left open or not well formed.
    Malformed,
    End,
}

/// What is wrong with the token or the comment that opens at a byte.
#[derive(Debug, Clone, Copy)]
pub(super) enum Fault {
    /// A comment or a quote that does not end.
    Unclosed,
    Ambiguous(&'static str),
}

impl Fault {
    pub(super) fn at_byte(self, sql: &str, at: usize) -> GuardError {
        match self {
            Self::Unclosed => GuardError::Parse(Some(Placed::at_byte(Near::Malformed, sql, at))),
            Self::Ambiguous(rewrite) => {
                GuardError::AmbiguousTokens(Placed::at_byte(rewrite, sql, at))
            }
        }
    }
}

impl fmt::Display for GuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.what())?;
        if let Some(SqlLocation { line, column }) = self.at() {
            write!(f, " at line {line}, column {column}")?;
        }
        f.write_str(&self.why())
    }
}

impl GuardError {
    /// Where an unparseable statement stopped parsing, when the parser said.
    pub fn location(&self) -> Option<SqlLocation> {
        match self {
            Self::Parse(stopped) => stopped.and_then(|stopped| stopped.at),
            _ => None,
        }
    }

    /// Where the refused part stands. The others name a clause or a limit.
    fn at(&self) -> Option<SqlLocation> {
        match self {
            Self::Parse(_) => self.location(),
            Self::MultiStatement(second) => second.at,
            Self::UnicodeEscapedIdentifier(at) => *at,
            Self::DeniedFunction(call) => call.at,
            Self::WriteInReadPath(part)
            | Self::AmbiguousTokens(part)
            | Self::DeniedRelation(part) => part.at,
            _ => None,
        }
    }
}
