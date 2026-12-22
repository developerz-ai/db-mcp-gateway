//! Which relations a statement reads from and under which names: enough to
//! know the tables a mistyped column could belong to. Read from the tokens,
//! so it can be wrong; a name taken for a table that is none is dropped by
//! the catalog, which knows no relation of that name.

use super::scan::{Kind, tokens};
use super::statement::{Source, Statement};

/// Relations looked at in one statement; more would only make the advice
/// longer.
const MAX_SOURCES: usize = 16;

/// Relations taken in, the CTEs among them included, before those are dropped,
/// and derived names kept. A statement has room for sixteen thousand, and
/// each relation is compared with all before it, each name with a mistyped
/// one.
const MAX_TAKEN_IN: usize = 4 * MAX_SOURCES;

/// Bare words that cannot name the table they stand behind.
const NOT_AN_ALIAS: &[&str] = &[
    "cross",
    "except",
    "fetch",
    "for",
    "full",
    "group",
    "having",
    "inner",
    "intersect",
    "join",
    "left",
    "limit",
    "natural",
    "offset",
    "on",
    "order",
    "returning",
    "right",
    "select",
    "set",
    "tablesample",
    "union",
    "using",
    "values",
    "when",
    "where",
    "window",
];

/// Bare words after which a `FROM` list is over.
const ENDS_FROM: &[&str] = &[
    "except",
    "fetch",
    "for",
    "group",
    "having",
    "intersect",
    "limit",
    "offset",
    "order",
    "returning",
    "select",
    "set",
    "union",
    "values",
    "when",
    "where",
    "window",
];

/// A keyword of the clauses told apart here.
pub(super) fn is_keyword(word: &str) -> bool {
    let opens_from = ["from", "into", "update", "only", "lateral", "with"];
    opens_from.contains(&word) || NOT_AN_ALIAS.contains(&word)
}

/// One level of parentheses.
#[derive(Debug, Clone, Copy, Default)]
struct Level {
    opened_at: usize,
    /// It holds a query, so a `FROM` in it is that query's — not the one in
    /// `extract(day FROM x)`.
    query: bool,
    in_from: bool,
    /// The next name is a relation's.
    item: bool,
    /// Opened where a relation could stand: what follows the closing
    /// parenthesis names the result.
    was_item: bool,
}

impl Statement {
    pub(super) fn read(sql: &str) -> Self {
        let mut read = Self {
            tokens: tokens(sql),
            ..Self::default()
        };
        let mut ctes = Vec::new();
        let (mut outer, mut at) = (Vec::new(), 0);
        let mut level = Level {
            query: true,
            ..Level::default()
        };
        while let Some(kind) = read.tokens.get(at).map(|token| token.kind.clone()) {
            let mut next = at + 1;
            match kind {
                Kind::Symbol('(') => {
                    // A join in parentheses, not a call or a column list.
                    let item = level.item && !read.follows_name(at) && !read.follows(at, "using");
                    let inner = Level {
                        opened_at: at,
                        in_from: item,
                        item,
                        was_item: level.item,
                        query: false,
                    };
                    level.item = false;
                    outer.push(std::mem::replace(&mut level, inner));
                }
                Kind::Symbol(')') => {
                    let closed = std::mem::replace(&mut level, outer.pop().unwrap_or_default());
                    if closed.was_item {
                        let (alias, after) = read.alias(next);
                        read.derived.extend(alias);
                        next = after;
                    } else if read.opens_cte(next) {
                        ctes.extend(read.name_before(closed.opened_at));
                    }
                }
                Kind::Symbol(',') => level.item = level.in_from,
                Kind::Name {
                    text,
                    quoted: false,
                } if is_keyword(&text) => read.keyword_at(&mut level, at, &text),
                Kind::Name { text, .. } if read.opens_cte(next) => ctes.push(text),
                Kind::Name { .. } if level.item => next = read.item(&mut level, at),
                _ => level.item = false,
            }
            at = next;
        }
        // A CTE hides a table of its name.
        read.sources
            .retain(|source| source.parts.len() > 1 || !ctes.contains(&source.parts[0]));
        read.sources.truncate(MAX_SOURCES);
        read.derived.extend(ctes);
        read.derived.truncate(MAX_TAKEN_IN);
        read
    }

    fn keyword_at(&self, level: &mut Level, at: usize, word: &str) {
        match word {
            "from" => {
                let of_query = level.query || self.follows(at, "delete");
                level.item = of_query && !self.follows(at, "distinct");
                level.in_from |= level.item;
            }
            // `FOR UPDATE` locks what is already named.
            "update" => level.item = !self.follows(at, "for"),
            "into" => level.item = true,
            "join" => {
                level.in_from = true;
                level.item = true;
            }
            // `DELETE … USING t`.
            "using" => level.item = level.in_from,
            "only" | "lateral" => {}
            _ => {
                level.query |= word == "select";
                level.item = false;
                level.in_from &= !ENDS_FROM.contains(&word);
            }
        }
    }

    /// Take in the relation, or function call, at `at`; the token after it.
    fn item(&mut self, level: &mut Level, at: usize) -> usize {
        let (parts, after) = self.chain(at);
        // `INSERT INTO t (a, b)` lists columns, not arguments.
        if self.symbol(after, '(') && !self.follows(at, "into") {
            // `item` stays set: what follows the arguments names the result.
            return after;
        }
        level.item = false;
        let (alias, after) = self.alias(after);
        let source = Source { parts, alias };
        if self.sources.len() < MAX_TAKEN_IN && !self.sources.contains(&source) {
            self.sources.push(source);
        }
        after
    }

    /// The alias at `at`, behind an optional `AS`, and the token after it.
    fn alias(&self, at: usize) -> (Option<String>, usize) {
        let name_at = at + usize::from(self.keyword(at, "as"));
        match self.tokens.get(name_at).map(|token| &token.kind) {
            Some(Kind::Name { text, quoted })
                if *quoted || !NOT_AN_ALIAS.contains(&text.as_str()) =>
            {
                (Some(text.clone()), name_at + 1)
            }
            _ => (None, at),
        }
    }

    /// `AS (`, `AS MATERIALIZED (`, `AS NOT MATERIALIZED (`.
    fn opens_cte(&self, at: usize) -> bool {
        let mut body = at + 1;
        body += usize::from(self.keyword(body, "not"));
        body += usize::from(self.keyword(body, "materialized"));
        self.keyword(at, "as") && self.symbol(body, '(')
    }

    fn follows(&self, at: usize, keyword: &str) -> bool {
        at > 0 && self.keyword(at - 1, keyword)
    }

    /// The name, not a keyword, right before `at`.
    fn name_before(&self, at: usize) -> Option<String> {
        match &self.tokens.get(at.checked_sub(1)?)?.kind {
            Kind::Name { text, quoted } if *quoted || !is_keyword(text) => Some(text.clone()),
            _ => None,
        }
    }

    fn follows_name(&self, at: usize) -> bool {
        self.name_before(at).is_some()
    }
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
