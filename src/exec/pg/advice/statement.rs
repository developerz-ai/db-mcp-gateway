//! A refused statement, read just far enough to advise on it: its tokens, what
//! the query the server pointed into reads from (`sources`), and which names
//! stand around that place.

use super::keywords::{is_alias, is_keyword, starts_query};
use super::scan::{Kind, Name, Token, tokens};
use super::sources;

/// Names taken from one comparison or argument list. Each is compared with
/// all before it, and then with every column the catalog answers.
const MAX_NAMES: usize = 32;

/// Words an operator starts with, behind a `NOT` or not.
const OPERATORS: &[&str] = &["between", "ilike", "in", "like", "similar"];

/// Words an expression ends at, those of [`is_keyword`] aside.
const ENDS_EXPRESSION: &[&str] = &["and", "as", "by", "case", "else", "end", "or", "then"];

/// A dotted name, part by part.
pub(super) type Chain = Vec<Name>;

/// One entry of a query's `FROM`, `JOIN`, `UPDATE` or `INTO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Source {
    /// What the rest of the query calls it.
    pub(super) called: Name,
    /// Its name, `[schema, table]` or `[table]`. `None` for a CTE, a subquery
    /// or a function: their columns are in no catalog.
    pub(super) relation: Option<Chain>,
}

impl Source {
    /// Whether a column written behind `of` is one of its; a bare one can be
    /// of any.
    pub(super) fn is_meant(&self, of: Option<&str>) -> bool {
        of.is_none_or(|of| self.called.text == of)
    }
}

#[derive(Debug, Default)]
pub(super) struct Statement {
    pub(super) tokens: Vec<Token>,
    /// The token the server pointed at.
    pub(super) refused: Option<usize>,
    /// What the query around it reads from and can name there; nothing when
    /// that is not certain.
    pub(super) sources: Vec<Source>,
    /// The CTEs that can be read there.
    pub(super) ctes: Vec<Name>,
    /// The token that query starts at.
    query: usize,
}

impl Statement {
    /// `sql`, refused at its 1-based character `position`.
    pub(super) fn read(sql: &str, position: usize) -> Self {
        let mut read = Self {
            tokens: tokens(sql),
            ..Self::default()
        };
        read.refused = read.token_at(sql, position);
        if let Some(refused) = read.refused {
            read.query = refused;
            if let Some(query) = sources::read(&read, refused) {
                read.ctes = query.ctes;
                (read.query, read.sources) = query.plain.unwrap_or((refused, Vec::new()));
            }
        }
        read
    }

    fn token_at(&self, sql: &str, position: usize) -> Option<usize> {
        let (byte, _) = sql.char_indices().nth(position.checked_sub(1)?)?;
        self.tokens
            .binary_search_by_key(&byte, |token| token.at)
            .ok()
    }

    /// The dotted name at `at`, and the token after it. No parts when one of
    /// them is not known here.
    pub(super) fn chain(&self, at: usize) -> (Chain, usize) {
        let (last, after) = self.chain_ends(at);
        let tokens = last.and_then(|last| self.tokens.get(at..=last));
        let parts = tokens.unwrap_or_default().iter().filter_map(Token::name);
        (parts.cloned().collect(), after)
    }

    /// The last part of the dotted name at `at`, and the token after it.
    pub(super) fn chain_ends(&self, at: usize) -> (Option<usize>, usize) {
        let (mut last, mut next) = (None, at);
        while self.tokens.get(next).and_then(Token::name).is_some() {
            last = Some(next);
            next += 1;
            if !self.is_symbol_at(next, '.') {
                break;
            }
            match self.tokens.get(next + 1).map(|token| &token.kind) {
                Some(Kind::Name(_)) => next += 1,
                Some(Kind::Literal | Kind::Unknown) => return (None, next + 2),
                _ => break,
            }
        }
        (last, next)
    }

    /// Whether the query pointed into names one of its results `name` before
    /// that place: `… AS name`.
    pub(super) fn names_output(&self, name: &str) -> bool {
        let mut depth = 0usize;
        let named = (self.query..self.refused.unwrap_or(0)).any(|at| {
            if self.is_symbol_at(at, '(') {
                depth += 1;
            } else if self.is_symbol_at(at, ')') {
                depth = depth.saturating_sub(1);
            }
            let next = self.tokens.get(at + 1).and_then(Token::name);
            depth == 0 && self.is_keyword_at(at, "as") && next.is_some_and(|next| next.text == name)
        });
        named && !self.sources.iter().any(|source| source.called.text == name)
    }

    /// The names in the comparison or argument list the token at `at` stands
    /// in — `o.user_id` for the `=` of `o.user_id = $1` — and whether a `$n`
    /// stands there too. What a parenthesis follows is left out: a function's
    /// name, or `IN`.
    pub(super) fn operands(&self, at: usize) -> (Vec<Chain>, bool) {
        let from = self
            .boundary((0..at).rev(), ('(', ')'))
            .map_or(0, |i| i + 1);
        let to = self
            .boundary(at..self.tokens.len(), (')', '('))
            .unwrap_or(self.tokens.len());
        self.names_in(from, to)
    }

    /// The names between the parenthesis at `open` and its counterpart, as
    /// [`Self::operands`] gives them.
    pub(super) fn arguments(&self, open: usize) -> (Vec<Chain>, bool) {
        self.names_in(open + 1, self.closed(open))
    }

    /// The counterpart of the parenthesis at `open`, or the end.
    pub(super) fn closed(&self, open: usize) -> usize {
        let mut depth = 0usize;
        let close = (open..self.tokens.len()).find(|at| {
            if self.is_symbol_at(*at, '(') {
                depth += 1;
            } else if self.is_symbol_at(*at, ')') {
                depth = depth.saturating_sub(1);
            }
            depth == 0
        });
        close.unwrap_or(self.tokens.len())
    }

    fn names_in(&self, from: usize, to: usize) -> (Vec<Chain>, bool) {
        let (mut names, mut param, mut i) = (Vec::new(), false, from);
        while i < to {
            param |= matches!(self.tokens[i].kind, Kind::Param(_));
            // The names of a query in it are of other tables.
            if self.is_symbol_at(i, '(') && self.word(i + 1).is_some_and(starts_query) {
                i = self.closed(i);
            }
            if self.tokens.get(i).and_then(Token::name).is_none() {
                i += 1;
                continue;
            }
            let (chain, after) = self.chain(i);
            // No column is a type (`x::date`), a function or a word of an operator.
            let of_type = i > 0 && self.is_symbol_at(i - 1, ':');
            let column = !of_type && !self.is_symbol_at(after, '(') && !self.is_operator(i);
            if names.len() < MAX_NAMES && column && !names.contains(&chain) {
                names.push(chain);
            }
            i = after;
        }
        (names, param)
    }

    /// The first of `tokens` that ends an expression: a clause's keyword, or
    /// a parenthesis (`out`) whose counterpart (`back`) is not among them.
    /// The one an `IN` opens does not end what the `IN` belongs to.
    fn boundary(
        &self,
        tokens: impl Iterator<Item = usize>,
        (out, back): (char, char),
    ) -> Option<usize> {
        let mut depth = 0usize;
        for at in tokens {
            if self.is_symbol_at(at, back) {
                depth += 1;
            } else if self.is_symbol_at(at, out) {
                match depth.checked_sub(1) {
                    Some(less) => depth = less,
                    None if self.follows(at, "in") => {}
                    None => return Some(at),
                }
            } else if depth == 0 && self.ends_expression(at) {
                return Some(at);
            }
        }
        None
    }

    /// Whether an operator that is a word, or the `NOT` before it, is at `at`.
    pub(super) fn is_operator(&self, at: usize) -> bool {
        OPERATORS.iter().any(|word| self.is_keyword_at(at, word)) || self.is_keyword_at(at, "not")
    }

    pub(super) fn ends_expression(&self, at: usize) -> bool {
        match self.word(at) {
            // `x NOT IN (…)` is one operator between its operands.
            Some("not") => !self.is_operator(at + 1),
            Some(word) => is_keyword(word) || ENDS_EXPRESSION.contains(&word),
            None => false,
        }
    }

    /// The bare word at `at`, which can be a keyword: behind a `.` or an `AS`
    /// any word is a name.
    pub(super) fn word(&self, at: usize) -> Option<&str> {
        let name = self.tokens.get(at)?.name()?;
        let named = at > 0 && (self.is_symbol_at(at - 1, '.') || self.is_keyword_at(at - 1, "as"));
        (!name.quoted && !named).then_some(&name.text)
    }

    /// The token of the alias at `at`, behind an optional `AS`, and the one
    /// after it.
    pub(super) fn alias(&self, at: usize) -> (Option<usize>, usize) {
        let name_at = at + usize::from(self.is_keyword_at(at, "as"));
        let name = self.tokens.get(name_at).and_then(Token::name);
        match name.filter(|name| is_alias(name)) {
            Some(_) => (Some(name_at), name_at + 1),
            None => (None, at),
        }
    }

    /// The parenthesis of the `AS (`, `AS MATERIALIZED (` or
    /// `AS NOT MATERIALIZED (` at `at`.
    pub(super) fn cte_body(&self, at: usize) -> Option<usize> {
        let mut body = at + 1;
        body += usize::from(self.is_keyword_at(body, "not"));
        body += usize::from(self.is_keyword_at(body, "materialized"));
        (self.is_keyword_at(at, "as") && self.is_symbol_at(body, '(')).then_some(body)
    }

    pub(super) fn follows(&self, at: usize, keyword: &str) -> bool {
        at > 0 && self.is_keyword_at(at - 1, keyword)
    }

    pub(super) fn is_keyword_at(&self, at: usize, keyword: &str) -> bool {
        self.tokens.get(at).is_some_and(|token| token.is(keyword))
    }

    pub(super) fn is_symbol_at(&self, at: usize, symbol: char) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| token.is_symbol(symbol))
    }
}

#[cfg(test)]
#[path = "statement_tests.rs"]
pub(super) mod tests;
