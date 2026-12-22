//! What a refusal tells the caller: the construct ([`GuardError::what`]), then
//! why it is refused and what to do instead ([`GuardError::why`]). The place
//! goes between the two. Every word is the gateway's own, but for the count,
//! the limit, and the keyword or symbol a parse stopped at.

use std::borrow::Cow;

use super::denylist::why_denied;
use super::error::{Call, GuardError, Near};
use super::statement;

const REWRITE: &str = "check the syntax there; if Postgres accepts it, write that part more plainly: \
     the gateway runs only what its own parser reads";

impl GuardError {
    pub(super) fn what(&self) -> Cow<'static, str> {
        match self {
            Self::Parse(_) => "could not parse SQL".into(),
            Self::TooDeep => "the statement nests too deeply for the gateway's parser".into(),
            Self::Empty => "there is no statement to run".into(),
            Self::MultiStatement(_) => "a second statement".into(),
            Self::NotAllowed(statement) => format!("statement `{statement}`").into(),
            Self::Unreadable(construct) => (*construct).into(),
            Self::Locking => "`FOR UPDATE` / `FOR SHARE`".into(),
            Self::WriteInReadPath(write) => format!("`{}` inside a query", write.part).into(),
            Self::SelectInto => "`SELECT ... INTO`".into(),
            Self::ExplainAnalyze => "`EXPLAIN ANALYZE`".into(),
            Self::ExplainAnalyzeWrite => "`EXPLAIN ANALYZE` of a write".into(),
            Self::ExplainShow => "`EXPLAIN` of a `SHOW`".into(),
            Self::UnicodeEscapedIdentifier(_) => "a Unicode-escaped identifier (U&\"…\")".into(),
            Self::AmbiguousTokens(_) => "the SQL text is ambiguous".into(),
            Self::TooComplex { limit, what } => {
                format!("the statement has more than {limit} {what}").into()
            }
            Self::TooMuchWork { limit } => format!(
                "the statement exceeds the parser work budget ({limit} steps at its length)"
            )
            .into(),
            Self::DeniedRelation(name) => format!("relation `{}`", name.part).into(),
            Self::DeniedFunction(call) => match call.part {
                Call::Named(name) => format!("function `{name}`").into(),
                Call::OrAlias(name) => format!("`{name}` before a parenthesis").into(),
                Call::AfterADot(name) => format!("`{name}` after a dot").into(),
            },
        }
    }

    pub(super) fn why(&self) -> Cow<'static, str> {
        match self {
            Self::Parse(None) => "; write it more plainly: the gateway runs only what its own \
                 parser reads"
                .into(),
            Self::Parse(Some(near)) => near.part.why(),
            Self::TooDeep => {
                "; nest it less deeply, for example with CTEs in place of nested subqueries".into()
            }
            Self::Empty => ": the text holds only whitespace, comments or `;`".into(),
            Self::MultiStatement(count) => format!(
                " is not allowed (got {}): send each statement in a call of its own; SET, \
                 BEGIN and COMMIT are not needed, every call runs in its own transaction under \
                 the grant's statement timeout",
                count.part
            )
            .into(),
            Self::NotAllowed(name) => {
                format!(" is not allowed: {}", statement::instead(name)).into()
            }
            Self::Unreadable(_) => {
                " is not allowed: the gateway cannot tell what it runs; write it plainly".into()
            }
            Self::Locking => " is not allowed: it locks rows other sessions write; drop the \
                 clause, a plain SELECT takes no row locks and also reads what SKIP LOCKED leaves out"
                .into(),
            Self::WriteInReadPath(_) => " is not allowed: a write must be the whole statement, \
                 not part of a WITH or a subquery; under a write grant start with INSERT, UPDATE \
                 or DELETE and read from subqueries"
                .into(),
            Self::SelectInto => " is not allowed: it creates a table; drop the INTO, the rows \
                 come back in the result"
                .into(),
            Self::ExplainAnalyze => " is not allowed in `sql`: it executes the statement; call \
                 the explain tool with `analyze: true`, or drop ANALYZE for the plan alone"
                .into(),
            Self::ExplainAnalyzeWrite => " is not allowed, whatever the grant: it executes the \
                 write; drop ANALYZE for the plan alone"
                .into(),
            Self::ExplainShow => " is not allowed: a setting has no plan; send the SHOW by \
                 itself with run_query"
                .into(),
            Self::UnicodeEscapedIdentifier(_) => {
                " is not allowed: spell the identifier plainly".into()
            }
            Self::AmbiguousTokens(rewrite) => format!(": {}", rewrite.part).into(),
            Self::TooComplex { .. } => "; split it into smaller statements".into(),
            Self::TooMuchWork { .. } => {
                "; nest it less deeply or split it into smaller statements".into()
            }
            Self::DeniedRelation(name) => {
                format!(" is not allowed: {}", why_denied(name.part)).into()
            }
            Self::DeniedFunction(call) => match call.part {
                Call::Named(name) => format!(" is not allowed: {}", why_denied(name)).into(),
                Call::OrAlias(name) => format!(
                    " is not allowed: Postgres can read it as a call of that function, and {}; if \
                     it is an alias, write `AS` before it or rename it",
                    why_denied(name)
                )
                .into(),
                Call::AfterADot(name) => format!(
                    " is not allowed: Postgres can read `x.name` as a call of that function, and \
                     {}; if it is a column, write it without its table or alias",
                    why_denied(name)
                )
                .into(),
            },
        }
    }
}

impl Near {
    fn why(self) -> Cow<'static, str> {
        match self {
            Self::Keyword(word) => format!(", near `{word}`; {REWRITE}").into(),
            Self::Symbol('`') => ", at a backquote; quote identifiers with double quotes".into(),
            Self::Symbol('\\') => ", at a backslash; psql commands such as \\d are not SQL: \
                 describe_schema lists tables and columns"
                .into(),
            Self::Symbol(symbol) => format!(", near `{symbol}`; {REWRITE}").into(),
            Self::Name => format!(", at a name; {REWRITE}").into(),
            Self::Literal => format!(", at a literal; {REWRITE}").into(),
            Self::Malformed => {
                ", at a literal, quoted name or comment that is not closed or not well formed"
                    .into()
            }
            Self::End => ": it ends where more was expected".into(),
        }
    }
}
