//! A database's refusal of one statement, in a form safe to hand the agent.
//!
//! An agent can only fix a query it was told what is wrong with: 11 % of
//! measured `run_query` calls were syntax errors that all surfaced as one
//! opaque code. So a statement-level database error keeps its SQLSTATE and a
//! gateway-worded message keyed by it, naming at most the identifier at the
//! parser's error position in the caller's SQL (`pg/redact.rs`): the server's
//! text can carry row data.
//! Connect-phase errors never become a [`DbRejection`]: they can name the
//! role, host or authentication method.

use std::fmt;

/// Longest server message passed through; anything past it is cut. Primary
/// messages are one line, so this only bounds a pathological echo of input.
const MAX_MESSAGE_CHARS: usize = 512;

/// Longest advice kept beside a rejection, in bytes. What makes it keeps its
/// lists well within.
const MAX_ADVICE: usize = 4_096;

/// Stand-in for the configured role name inside a server message.
const ROLE_PLACEHOLDER: &str = "\"<role>\"";

/// What a rejection means to the caller. Tools map each to a stable code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectionKind {
    /// SQLSTATE `42501` (`insufficient_privilege`), or `25006`
    /// (`read_only_sql_transaction`): a write attempted inside the read
    /// tier's read-only transaction — e.g. by a function the guard cannot
    /// see into — is a missing write privilege, not a syntax error. Also a
    /// Redis `NOPERM` reply: the ACL user may not run that command or touch
    /// that key. Also Mongo's `Unauthorized` (code `13`).
    PermissionDenied,
    /// SQLSTATE `42P01` (`undefined_table`) or `42703` (`undefined_column`).
    UndefinedObject,
    /// Any other statement-level error.
    Other,
}

/// Which diagnostic raised the error, where one SQLSTATE covers several and
/// the caller needs a different answer to each. Told by the server function's
/// name: the message is localised, the function is not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum RaisedBy {
    /// `42P01`: a name qualified by something `FROM` does not list.
    MissingFromEntry,
    /// `42883`: a function call, not an operator.
    FunctionCall,
    #[default]
    Other,
}

impl RaisedBy {
    fn routine(name: Option<&str>) -> Self {
        match name {
            Some("errorMissingRTE") => Self::MissingFromEntry,
            Some("ParseFuncOrColumn") => Self::FunctionCall,
            _ => Self::Other,
        }
    }
}

/// The types a refused statement gave, by the names the server has for them:
/// what a mismatch is about, and names no schema column would.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Given {
    /// `text ->> unknown`; without a `left` it stands before its operand.
    Operator {
        left: Option<String>,
        symbol: String,
        right: String,
    },
    /// A function's arguments. One that is a bare string is `unknown`.
    Arguments(Vec<String>),
    /// Two that had to be of one type, as the branches of a `CASE` do.
    Unlike(String, String),
    /// A condition that is none.
    Condition(String),
    /// A value written to a column of another type.
    Assigned { column: String, value: String },
    /// A cast there is none for.
    Cast { from: String, to: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbRejection {
    /// A Postgres SQLSTATE, a Redis error code, or a Mongo error code.
    sqlstate: String,
    message: String,
    position: Option<usize>,
    hint: Option<String>,
    near_misses: Vec<String>,
    /// Boxed: with it inline a `Result` of the exec layer is a large one.
    diagnosis: Box<Diagnosis>,
}

/// What the advice is worked out from, and no answer holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Diagnosis {
    raised_by: RaisedBy,
    given: Option<Given>,
}

impl DbRejection {
    /// `role` is the configured target role; every quoted occurrence of it in
    /// `message` is replaced, because Postgres names the role in privilege
    /// errors (`permission denied to set role "app"`).
    pub(crate) fn new(sqlstate: &str, message: &str, role: &str) -> Self {
        Self {
            sqlstate: sqlstate.to_string(),
            message: redact_role(message, role, MAX_MESSAGE_CHARS),
            position: None,
            hint: None,
            near_misses: Vec::new(),
            diagnosis: Box::default(),
        }
    }

    /// `position` is a 1-based character offset into the caller's statement.
    pub(crate) fn with_position(mut self, position: Option<usize>) -> Self {
        self.position = position;
        self
    }

    /// `hint` is a server hint already judged free of row data (see
    /// `pg::redact::safe_hint`); the role is redacted here as in the message.
    pub(crate) fn with_hint(mut self, hint: Option<&str>, role: &str) -> Self {
        self.hint = hint.map(|hint| redact_role(hint, role, MAX_MESSAGE_CHARS));
        self
    }

    pub(crate) fn with_near_misses(mut self, near_misses: Vec<String>) -> Self {
        self.near_misses = near_misses;
        self
    }

    /// The gateway's own `advice`, behind whatever hint the server gave: each
    /// sentence whole or not at all, since half a name reads as another one.
    pub(crate) fn with_advice(mut self, advice: &[String], role: &str) -> Self {
        let mut told = String::new();
        for sentence in advice {
            let sentence = redact_role(sentence, role, usize::MAX);
            if told.len() + sentence.len() <= MAX_ADVICE {
                told.push_str(if told.is_empty() { "" } else { "; " });
                told.push_str(&sentence);
            }
        }
        if !told.is_empty() {
            self.hint = Some(match self.hint {
                Some(hint) => format!("{hint} {told}"),
                None => told,
            });
        }
        self
    }

    /// `routine` is the server function that raised the error, never shown.
    pub(crate) fn with_raised_by(mut self, routine: Option<&str>) -> Self {
        self.diagnosis.raised_by = RaisedBy::routine(routine);
        self
    }

    pub(crate) fn raised_by(&self) -> RaisedBy {
        self.diagnosis.raised_by
    }

    pub(crate) fn with_given(mut self, given: Option<Given>) -> Self {
        self.diagnosis.given = given;
        self
    }

    pub(crate) fn given(&self) -> Option<&Given> {
        self.diagnosis.given.as_ref()
    }

    /// Move [`Self::position`] back by `chars`: the statement the target saw
    /// was the caller's behind a `chars`-long prefix (`EXPLAIN (…) `).
    pub(crate) fn behind_prefix(mut self, chars: usize) -> Self {
        self.position = self
            .position
            .and_then(|at| at.checked_sub(chars))
            .filter(|at| *at > 0);
        self
    }

    pub fn sqlstate(&self) -> &str {
        &self.sqlstate
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Where in the caller's statement the target located the error: a
    /// 1-based character offset, as Postgres reports it. `None` when the
    /// error was raised at run time or by another engine.
    pub fn position(&self) -> Option<usize> {
        self.position
    }

    /// What the gateway knows to help against every such error, else the
    /// server's hint, only when it is a parser or catalog hint (SQLSTATE class
    /// `42`, raised at a position in the caller's statement); and after it what
    /// the catalog says of the names around that position: a table's columns,
    /// a column's type and the cast it needs, an enum's labels. The role
    /// redacted; never `DETAIL`, never a value from a row.
    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Up to five names to use instead, as SQL would spell them, best first,
    /// from the catalog the read role can see: tables or columns close to an
    /// undefined one, the columns an ambiguous name could mean, the
    /// signatures of a function called with other arguments. Empty when none
    /// is close or the lookup did not finish in time.
    pub fn near_misses(&self) -> &[String] {
        &self.near_misses
    }

    pub fn kind(&self) -> RejectionKind {
        match self.sqlstate.as_str() {
            // Redis error codes are upper-case words, never five-character
            // SQLSTATEs, so the two code spaces cannot collide.
            // `13`: Mongo's `Unauthorized`. Numeric, so it collides with
            // neither five-character SQLSTATEs nor upper-case Redis codes.
            "42501" | "25006" | "NOPERM" | "13" => RejectionKind::PermissionDenied,
            // `26`: Mongo's `NamespaceNotFound`.
            "42P01" | "42703" | "26" => RejectionKind::UndefinedObject,
            _ => RejectionKind::Other,
        }
    }
}

/// `text` with every quoted occurrence of `role` replaced, cut to `max`
/// characters.
fn redact_role(text: &str, role: &str, max: usize) -> String {
    let quoted_role = format!("\"{role}\"");
    // Repeat until none is left: a single `replace` pass skips an occurrence
    // that shares its opening quote with the previous one (`"app"app"`). Ends:
    // every pass removes a role-name occurrence and the placeholder adds none.
    let mut redacted = text.to_string();
    while redacted.contains(&quoted_role) {
        redacted = redacted.replace(&quoted_role, ROLE_PLACEHOLDER);
    }
    redacted.chars().take(max).collect()
}

impl fmt::Display for DbRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.sqlstate, self.message)
    }
}

#[cfg(test)]
#[path = "rejection_tests.rs"]
mod tests;
