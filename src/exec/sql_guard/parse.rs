//! The guard's own parse of a statement, within the work budget.

use sqlparser::ast::Statement;
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::{Parser, ParserError};
use sqlparser::tokenizer::{Token, TokenWithSpan, Tokenizer, TokenizerError};

use super::budget::{self, Work};
use super::error::{Near, Placed};
use super::pg_scan::{self, Kind};
use super::statement::keyword;
use super::{GuardError, SqlLocation};

/// The statements of `sql`, read to its end.
pub(super) fn parse(sql: &str) -> Result<Vec<Statement>, GuardError> {
    let (parsed, Work { steps, allowance }) = measured(sql)?;
    tracing::debug!(steps, allowance, "SQL guard parse");
    parsed
}

/// [`parse`], and the work it took; an error when `sql` has no tokens to parse.
pub(super) fn measured(
    sql: &str,
) -> Result<(Result<Vec<Statement>, GuardError>, Work), GuardError> {
    let tokens = Tokenizer::new(&PostgreSqlDialect {}, sql)
        .tokenize_with_location()
        .map_err(malformed)?;
    let tokens = spaced_once(tokens);
    let count = tokens.iter().filter(|token| !is_space(token)).count();
    let allowance = budget::allowance(count, sql.len());
    Ok(budget::metered(allowance, |dialect| {
        let mut parser = Parser::new(dialect).with_tokens_with_locations(tokens);
        let statements = parser.parse_statements().map_err(|err| refusal(sql, err))?;
        let next = parser.peek_token_ref();
        match next.token {
            Token::EOF => Ok(statements),
            _ => Err(stopped(sql, SqlLocation::of(next.span.start))),
        }
    }))
}

/// The parser's message quotes the statement: only the place is taken, and
/// whether the text ended there.
fn refusal(sql: &str, err: ParserError) -> GuardError {
    match err {
        ParserError::ParserError(message) | ParserError::TokenizerError(message) => {
            if message.ends_with("found: EOF") {
                return GuardError::Parse(Some(Placed::new(Near::End, None)));
            }
            stopped(sql, SqlLocation::from_message(&message))
        }
        ParserError::RecursionLimitExceeded => GuardError::TooDeep,
    }
}

/// The parser stopped at `at`.
fn stopped(sql: &str, at: Option<SqlLocation>) -> GuardError {
    let placed = |place: SqlLocation| Placed::new(near(sql, place).unwrap_or(Near::End), at);
    GuardError::Parse(at.map(placed))
}

/// What stands at `at`; `None` past the last token.
fn near(sql: &str, at: SqlLocation) -> Option<Near> {
    let at = at.byte_in(sql)?;
    let lexemes = pg_scan::scan(sql).ok()?;
    let lexeme = lexemes.iter().find(|l| (l.start..l.end).contains(&at))?;
    Some(match lexeme.kind {
        Kind::Word => match keyword(&sql[lexeme.start..lexeme.end]) {
            Some(keyword) => Near::Keyword(keyword),
            None => Near::Name,
        },
        Kind::QuotedIdent | Kind::Param => Near::Name,
        Kind::Str | Kind::Number => Near::Literal,
        Kind::Symbols => Near::Symbol(sql[at..].chars().next()?),
    })
}

/// Text that is not a sequence of tokens.
pub(super) fn malformed(err: TokenizerError) -> GuardError {
    let at = SqlLocation::of(err.location);
    GuardError::Parse(Some(Placed::new(Near::Malformed, at)))
}

/// `tokens`, one whitespace or comment where there were several: the parser
/// steps over each every time it looks ahead.
fn spaced_once(mut tokens: Vec<TokenWithSpan>) -> Vec<TokenWithSpan> {
    tokens.dedup_by(|next, kept| is_space(next) && is_space(kept));
    tokens
}

fn is_space(token: &TokenWithSpan) -> bool {
    matches!(token.token, Token::Whitespace(_))
}
