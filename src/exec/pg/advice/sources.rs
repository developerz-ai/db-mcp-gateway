//! Which relations the query the server pointed into reads from, and under
//! which names: the tables a mistyped column could belong to, and no other
//! query's of the statement.
//!
//! Read from the tokens, so not every scope can be told. What cannot is a
//! query of its own that reads nothing, and nothing is advised on it. A name
//! taken for a table that is none is dropped by the catalog.

use std::collections::HashSet;

use super::keywords::{ends_from, is_keyword};
use super::scan::{Kind, Token};
use super::statement::{Source, Statement};

/// Relations looked at for one refusal; more would only make the advice
/// longer.
const MAX_SOURCES: usize = 16;

/// A [`Source`] of the query that starts at the token `query`, by its tokens:
/// most are of no interest, and a statement has room for sixteen thousand.
struct Item {
    query: usize,
    at: usize,
    called: usize,
    is_table: bool,
}

/// A query whose sources can be named at one place, as far as the token
/// `upto`: a join's condition knows no table behind it.
struct Reach {
    query: usize,
    upto: usize,
}

/// One level of parentheses.
#[derive(Debug, Default)]
struct Level {
    opened_at: usize,
    /// The token its query starts at; a parenthesis that opens none is part
    /// of the query around it.
    query: usize,
    /// It holds a query, so a `FROM` in it is that query's — not the one in
    /// `extract(day FROM x)`.
    reads: bool,
    in_from: bool,
    /// The next name is a relation's.
    item: bool,
    /// Opened where a relation could stand: what follows the closing
    /// parenthesis names the result.
    was_item: bool,
    /// No query around it lends it its tables.
    walled: bool,
    /// The CTE it is the body of.
    body_of: Option<String>,
    /// The CTEs a query in it can read by now.
    ctes: HashSet<String>,
    recursive: bool,
    /// Its queries are combined, so an `ORDER BY` sorts what no table has.
    combined: bool,
    /// Its `INSERT`, whose table `ON CONFLICT` and `RETURNING` are about.
    insert: Option<usize>,
}

/// Goes through a statement's tokens once, from the first.
pub(super) struct Reader<'s> {
    of: &'s Statement,
    level: Level,
    outer: Vec<Level>,
    items: Vec<Item>,
    /// The CTE whose body the next parenthesis opens.
    cte: Option<String>,
}

impl<'s> Reader<'s> {
    pub(super) fn new(of: &'s Statement) -> Self {
        Self {
            of,
            level: Level {
                reads: true,
                ..Level::default()
            },
            outer: Vec::new(),
            items: Vec::new(),
            cte: None,
        }
    }

    /// The token the query around the token `refused` starts at, and what can
    /// be named there, the nearest query's first.
    pub(super) fn sources_at(mut self, refused: usize) -> (usize, Vec<Source>) {
        let mut reach: Vec<Reach> = Vec::new();
        let mut at = 0;
        while let Some(token) = self.of.tokens.get(at) {
            if reach.is_empty() && at >= refused {
                reach = self.reach(at);
            }
            at = self.step(at, token);
        }
        let mut sources: Vec<Source> = Vec::new();
        for (depth, reached) in reach.iter().enumerate() {
            let named = self
                .items
                .iter()
                .filter(|item| item.query == reached.query && item.at < reached.upto);
            for item in named {
                let Some(called) = self.of.tokens.get(item.called).and_then(Token::name) else {
                    continue;
                };
                if sources.len() == MAX_SOURCES {
                    break;
                }
                // A name nearer by hides the same one further out.
                if sources.iter().all(|other| other.called.text != called.text) {
                    sources.push(Source {
                        called: called.clone(),
                        relation: item.is_table.then(|| self.of.chain(item.at).0),
                        outer: depth > 0,
                    });
                }
            }
        }
        (reach.first().map_or(0, |nearest| nearest.query), sources)
    }

    fn reach(&self, at: usize) -> Vec<Reach> {
        let mut reach: Vec<Reach> = Vec::new();
        let mut walled = false;
        for level in std::iter::once(&self.level).chain(self.outer.iter().rev()) {
            let upto = if level.in_from { at } else { usize::MAX };
            let last = walled || reach.len() == MAX_SOURCES;
            match reach.last_mut() {
                Some(same) if same.query == level.query => same.upto = same.upto.min(upto),
                Some(_) if last => break,
                _ => reach.push(Reach {
                    query: level.query,
                    upto,
                }),
            }
            walled |= level.walled;
        }
        reach
    }

    /// Take in the token at `at`, or the entry of a `FROM` it starts; the
    /// token to go on from.
    fn step(&mut self, at: usize, token: &Token) -> usize {
        let next = at + 1;
        if let Some(word) = self.of.word(at).filter(|word| is_keyword(word)) {
            self.keyword(at, word);
            return next;
        }
        match &token.kind {
            Kind::Symbol('(') => self.open(at),
            Kind::Symbol(')') => return self.close(next),
            Kind::Symbol(',') => self.level.item = self.level.in_from,
            Kind::Name(name) if self.of.opens_cte(next) => self.cte = Some(name.text.clone()),
            Kind::Name(name) if self.level.item => return self.item(at, &name.text),
            _ => self.level.item = false,
        }
        next
    }

    fn open(&mut self, at: usize) {
        let was_item = std::mem::take(&mut self.level.item);
        // `USING (a)` lists names both sides have, and takes them bare only:
        // what a table has is no advice there.
        let listed = self.of.follows(at, "using");
        // A join in parentheses, not a call or a column list.
        let join = was_item && !listed && self.of.name_before(at).is_none();
        let body_of = self.cte.take();
        if self.level.recursive {
            self.level.ctes.extend(body_of.clone());
        }
        let inner = Level {
            opened_at: at,
            query: if listed { at } else { self.level.query },
            in_from: join,
            item: join,
            was_item,
            walled: body_of.is_some() || (was_item && !self.of.follows(at, "lateral")),
            body_of,
            ..Level::default()
        };
        self.outer.push(std::mem::replace(&mut self.level, inner));
    }

    /// Leave a parenthesis, and the alias behind it.
    fn close(&mut self, next: usize) -> usize {
        let around = self.outer.pop().unwrap_or_default();
        let closed = std::mem::replace(&mut self.level, around);
        if closed.body_of.is_some() {
            self.level.ctes.extend(closed.body_of);
        } else if closed.was_item {
            let (alias, after) = self.of.alias(next);
            self.take_in(next, alias, false);
            return after;
        } else if self.of.opens_cte(next) {
            // `name (a, b) AS (`
            let name = self.of.name_before(closed.opened_at);
            self.cte = name.map(|name| name.text.clone());
        }
        next
    }

    fn keyword(&mut self, at: usize, word: &str) {
        let of = self.of;
        let item = std::mem::take(&mut self.level.item);
        match word {
            "select" | "values" | "delete" => self.starts(at),
            "insert" => {
                self.starts(at);
                self.level.insert = Some(at);
            }
            // `FOR UPDATE` locks what is already named, and `DO UPDATE` is
            // about the table inserted into.
            "update" => {
                if !["for", "key", "do"].iter().any(|word| of.follows(at, word)) {
                    self.starts(at);
                    self.level.item = true;
                }
            }
            "from" if self.level.reads && !of.follows(at, "distinct") => {
                // `SET` assigns to columns of the table updated alone, what
                // stands behind can be of any: the two are told apart.
                if of.is_keyword_at(self.level.query, "update") {
                    self.starts(at);
                }
                self.level.in_from = true;
                self.level.item = true;
            }
            "into" => self.level.item = true,
            "join" => {
                self.level.in_from = true;
                self.level.item = true;
            }
            // `DELETE … USING t`.
            "using" => self.level.item = self.level.in_from,
            "only" | "lateral" => self.level.item = item,
            "with" => self.level.recursive = of.is_keyword_at(at + 1, "recursive"),
            "order" if self.level.combined => self.starts(at),
            "conflict" | "returning" => {
                self.level.query = self.level.insert.unwrap_or(self.level.query);
            }
            "union" | "intersect" | "except" => self.level.combined = true,
            _ => {}
        }
        self.level.in_from &= !ends_from(word);
    }

    /// A query starts at `at`.
    fn starts(&mut self, at: usize) {
        self.level.query = at;
        self.level.reads = true;
        self.level.in_from = false;
    }

    /// Take in the relation, or function call, whose `name` starts at `at`;
    /// the token after it.
    fn item(&mut self, at: usize, name: &str) -> usize {
        let (last, after) = self.of.chain_ends(at);
        // `INSERT INTO t (a, b)` lists columns, not arguments.
        if self.of.is_symbol_at(after, '(') && !self.of.follows(at, "into") {
            // `item` stays set: what follows the arguments names the result.
            return after;
        }
        self.level.item = false;
        let (alias, after) = self.of.alias(after);
        if last.is_some() {
            let is_table = last != Some(at) || !self.is_cte(name);
            self.take_in(at, alias.or(last), is_table);
        }
        after
    }

    fn take_in(&mut self, at: usize, called: Option<usize>, is_table: bool) {
        self.items.extend(called.map(|called| Item {
            query: self.level.query,
            at,
            called,
            is_table,
        }));
    }

    /// Whether `name` is a CTE here rather than a table: one written before,
    /// for this query or one around it.
    fn is_cte(&self, name: &str) -> bool {
        let around = self.outer.iter().chain([&self.level]);
        around.into_iter().any(|level| level.ctes.contains(name))
    }
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
