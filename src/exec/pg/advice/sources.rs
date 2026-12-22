//! What the query the server pointed into reads from: the tables a mistyped
//! column could belong to.
//!
//! Only what is read with certainty is told, since a column that cannot be
//! named there sends the caller into the next refusal: a `SELECT` from tables
//! joined one after another, an `UPDATE`, a `DELETE`, and the columns an
//! `INSERT` lists. Anything else (a set operation, a join in parentheses,
//! renamed columns, a word not expected) is not read at all, and no column is
//! advised. Nor are those of a query around the one pointed into.

use super::keywords::{ends_from, starts_query};
use super::scan::Name;
use super::statement::{Source, Statement};

/// A query that reads from more is not advised on.
const MAX_SOURCES: usize = 16;

/// The query around the token `refused`.
pub(super) struct Query {
    /// The CTEs that can be read at `refused`; each hides a table.
    pub(super) ctes: Vec<Name>,
    /// The token it starts at, and what can be named at `refused`. `None` when
    /// it is no plain query.
    pub(super) plain: Option<(usize, Vec<Source>)>,
}

/// `None` when there is no telling which that is.
pub(super) fn read(of: &Statement, refused: usize) -> Option<Query> {
    let (after, around) = groups(of, refused);
    let mut bodies = vec![(0, of.tokens.len())];
    bodies.extend(around.iter().map(|open| (open + 1, after[*open] - 1)));
    let mut reader = Reader {
        of,
        refused,
        after,
        ctes: Vec::new(),
    };
    let mut query = None;
    for (mut start, end) in bodies {
        if of.word(start) == Some("explain") {
            start = reader.find(start, end, |at| of.word(at).is_some_and(starts_query))?;
        }
        if of.word(start).is_some_and(starts_query) {
            let start = reader.behind_with(start)?;
            // Its own `WITH` stands in the middle, and is not read.
            if of.word(start) == Some("insert") && reader.word_from(start, end, "with").is_some() {
                return None;
            }
            query = Some((start, end));
        } else if start == 0 && !of.is_symbol_at(start, '(') {
            return None;
        }
    }
    let (start, end) = query.filter(|(start, _)| *start <= refused)?;
    Some(Query {
        plain: reader.sources(start, end).map(|sources| (start, sources)),
        ctes: reader.ctes.into_iter().cloned().collect(),
    })
}

/// The token behind each one, behind all it holds for a parenthesis, and the
/// parentheses open at `refused`, the outermost first.
fn groups(of: &Statement, refused: usize) -> (Vec<usize>, Vec<usize>) {
    let mut after: Vec<usize> = (1..=of.tokens.len()).collect();
    let (mut open, mut around) = (Vec::new(), Vec::new());
    for at in 0..of.tokens.len() {
        if at == refused {
            around.clone_from(&open);
        }
        if of.is_symbol_at(at, '(') {
            open.push(at);
            // Until it is closed it holds all the rest.
            after[at] = of.tokens.len() + 1;
        } else if of.is_symbol_at(at, ')')
            && let Some(opened) = open.pop()
        {
            after[opened] = at + 1;
        }
    }
    (after, around)
}

struct Reader<'s> {
    of: &'s Statement,
    refused: usize,
    after: Vec<usize>,
    ctes: Vec<&'s Name>,
}

impl<'s> Reader<'s> {
    /// The first token from `start` to `end`, but for those in parentheses,
    /// that `is` the one.
    fn find(&self, start: usize, end: usize, is: impl Fn(usize) -> bool) -> Option<usize> {
        std::iter::successors(Some(start), |at| self.after.get(*at).copied())
            .take_while(|at| *at < end)
            .find(|at| is(*at))
    }

    fn word_from(&self, start: usize, end: usize, word: &str) -> Option<usize> {
        self.find(start, end, |at| {
            // `IS DISTINCT FROM` is an operator.
            self.of.word(at) == Some(word) && !self.of.follows(at, "distinct")
        })
    }

    /// Where the query at `start` starts behind its `WITH`, whose CTEs are
    /// taken in.
    fn behind_with(&mut self, start: usize) -> Option<usize> {
        let of = self.of;
        if of.word(start) != Some("with") {
            return Some(start);
        }
        let recursive = of.word(start + 1) == Some("recursive");
        let mut at = start + 1 + usize::from(recursive);
        loop {
            let name = of.tokens.get(at)?.name()?;
            // `name (a, b) AS (`
            let named = of.is_symbol_at(at + 1, '(');
            let body = of.cte_body(if named { self.after[at + 1] } else { at + 1 })?;
            let next = self.after[body];
            // To its own body its name is a table's, unless it is recursive.
            if recursive || next <= self.refused {
                self.ctes.push(name);
            }
            if !of.is_symbol_at(next, ',') {
                return of.word(next).is_some_and(starts_query).then_some(next);
            }
            at = next + 1;
        }
    }

    /// What can be named at `refused` in the query from `start` to `end`.
    fn sources(&self, start: usize, end: usize) -> Option<Vec<Source>> {
        let of = self.of;
        let from = |start| self.word_from(start, end, "from");
        match (of.word(start)?, of.word(start + 1)) {
            ("select", _) => {
                let other = ["union", "intersect", "except", "into"];
                if other
                    .iter()
                    .any(|word| self.word_from(start, end, word).is_some())
                {
                    return None;
                }
                match from(start) {
                    Some(from) => self.list(from + 1, end, Vec::new()),
                    None => Some(Vec::new()),
                }
            }
            ("update", _) => {
                let (table, next) = self.entry(start + 1)?;
                match from(next) {
                    // `SET` takes a bare name of the table updated, and gives
                    // it a value of any.
                    Some(from) if self.refused < from => None,
                    Some(from) => self.list(from + 1, end, vec![table]),
                    None => (of.word(next) == Some("set")).then(|| vec![table]),
                }
            }
            ("delete", Some("from")) => {
                let (table, next) = self.entry(start + 2)?;
                match of.word(next) {
                    Some("using") => self.list(next + 1, end, vec![table]),
                    _ => self.is_over(next, end).then(|| vec![table]),
                }
            }
            ("insert", Some("into")) => {
                let (last, next) = of.chain_ends(start + 2);
                let (alias, columns) = of.alias(next);
                let listed = of.is_symbol_at(columns, '(')
                    && (columns..self.after[columns]).contains(&self.refused);
                let called = of.tokens.get(alias.or(last)?)?.name()?.clone();
                let relation = Some(of.chain(start + 2).0);
                listed.then(|| vec![Source { called, relation }])
            }
            _ => None,
        }
    }

    /// `read` and the entries of the `FROM` list at `at`: all of them, or in
    /// the condition of a join those it joins.
    fn list(&self, mut at: usize, end: usize, mut read: Vec<Source>) -> Option<Vec<Source>> {
        let of = self.of;
        // Whether the refusal is about the list, and about what stands before
        // the token `next` in it.
        let listed = self.refused >= at;
        let is_before = |next: usize| listed && self.refused < next;
        let (mut joined, mut conditional) = (read.len(), false);
        loop {
            let (source, next) = self.entry(at)?;
            let twice = read
                .iter()
                .any(|other| other.called.text == source.called.text);
            if twice || is_before(next) || read.len() == MAX_SOURCES {
                return None;
            }
            read.push(source);
            at = next;
            if conditional && of.word(at) == Some("on") {
                let ends = |at| {
                    self.is_over(at, end) || of.is_symbol_at(at, ',') || self.join(at).is_some()
                };
                at = self.find(at + 1, end, ends).unwrap_or(end);
                if is_before(at) {
                    return Some(read.split_off(joined));
                }
            } else if conditional {
                // `USING (a)` takes a name both sides have, and that bare.
                let using = of.word(at) == Some("using") && of.is_symbol_at(at + 1, '(');
                at = using.then(|| self.after[at + 1])?;
                if is_before(at) {
                    return None;
                }
            }
            if self.is_over(at, end) {
                return Some(read);
            }
            if of.is_symbol_at(at, ',') {
                // A condition behind it knows nothing before it.
                (joined, conditional, at) = (read.len(), false, at + 1);
            } else {
                (conditional, at) = self.join(at)?;
            }
        }
    }

    /// Whether the join at `at` takes a condition, and the token behind it.
    fn join(&self, at: usize) -> Option<(bool, usize)> {
        let of = self.of;
        let conditional = !matches!(of.word(at)?, "cross" | "natural");
        let mut join = at + usize::from(!conditional && of.word(at) == Some("natural"));
        join += match of.word(join)? {
            "inner" | "cross" => 1,
            "left" | "right" | "full" => 1 + usize::from(of.word(join + 1) == Some("outer")),
            _ => 0,
        };
        (of.word(join) == Some("join")).then_some((conditional, join + 1))
    }

    /// Whether the list of what is read is over at `at`.
    fn is_over(&self, at: usize, end: usize) -> bool {
        at >= end || self.of.is_symbol_at(at, ';') || self.of.word(at).is_some_and(ends_from)
    }

    /// The table, CTE, subquery or function at `at`, and the token behind it.
    fn entry(&self, at: usize) -> Option<(Source, usize)> {
        let of = self.of;
        let at = at + usize::from(matches!(of.word(at), Some("lateral" | "only")));
        let (last, mut next) = of.chain_ends(at);
        let holds = of.is_symbol_at(next, '(');
        let subquery = holds && next == at && of.word(at + 1).is_some_and(starts_query);
        if last.is_none() && !subquery {
            return None;
        }
        if holds {
            next = self.after[next];
        }
        let is_table = !holds && !self.is_cte(at, last);
        let (alias, mut next) = of.alias(next);
        // `AS x (a, b)`: its columns go by other names.
        if of.is_symbol_at(next, '(') {
            if is_table {
                return None;
            }
            next = self.after[next];
        }
        let called = of.tokens.get(alias.or(last)?)?.name()?.clone();
        let relation = is_table.then(|| of.chain(at).0);
        Some((Source { called, relation }, next))
    }

    fn is_cte(&self, at: usize, last: Option<usize>) -> bool {
        let name = self.of.tokens.get(at).and_then(|token| token.name());
        last == Some(at)
            && name.is_some_and(|name| self.ctes.iter().any(|cte| cte.text == name.text))
    }
}

#[cfg(test)]
#[path = "sources_tests.rs"]
mod tests;
