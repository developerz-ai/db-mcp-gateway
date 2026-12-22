//! A refused statement, read just far enough to advise on it: its tokens, the
//! relations it reads from (`sources`), and which names stand around the
//! place the server pointed at.

use super::scan::{Kind, Token};
use super::sources::is_keyword;

/// Names taken from one comparison or argument list. Each is compared with
/// all before it, and then with every column the catalog answers.
const MAX_NAMES: usize = 32;

/// A relation in the statement's `FROM`, `JOIN`, `UPDATE` or `INTO`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Source {
    /// Its name as written, resolved: `[schema, table]` or `[table]`.
    pub(super) parts: Vec<String>,
    pub(super) alias: Option<String>,
}

impl Source {
    /// What the rest of the statement calls it.
    pub(super) fn called(&self) -> &str {
        match (&self.alias, self.parts.last()) {
            (Some(alias), _) => alias,
            (None, Some(table)) => table,
            (None, None) => "",
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Statement {
    pub(super) tokens: Vec<Token>,
    pub(super) sources: Vec<Source>,
    /// What it calls its CTEs, and the subqueries and functions in `FROM`:
    /// their columns are in no catalog.
    pub(super) derived: Vec<String>,
}

impl Statement {
    /// The dotted name at `at`, and the token after it.
    pub(super) fn chain(&self, at: usize) -> (Vec<String>, usize) {
        let (mut parts, mut next) = (Vec::new(), at);
        while let Some(name) = self.tokens.get(next).and_then(Token::name) {
            parts.push(name.to_owned());
            next += 1;
            let more = self
                .tokens
                .get(next + 1)
                .is_some_and(|t| t.name().is_some());
            if !(self.symbol(next, '.') && more) {
                break;
            }
            next += 1;
        }
        (parts, next)
    }

    /// Index of the token that starts at the 1-based character `position` of
    /// `sql`, the text this was read from.
    pub(super) fn token_at(&self, sql: &str, position: usize) -> Option<usize> {
        let (byte, _) = sql.char_indices().nth(position.checked_sub(1)?)?;
        self.tokens
            .binary_search_by_key(&byte, |token| token.at)
            .ok()
    }

    pub(super) fn is_quoted(&self, at: usize) -> bool {
        matches!(
            self.tokens.get(at).map(|token| &token.kind),
            Some(Kind::Name { quoted: true, .. })
        )
    }

    /// Whether the statement names one of its own results `name`: `… AS name`.
    pub(super) fn names_output(&self, name: &str) -> bool {
        let named = self
            .tokens
            .windows(2)
            .any(|pair| pair[0].is("as") && pair[1].name() == Some(name));
        named && !self.sources.iter().any(|source| source.called() == name)
    }

    /// The names in the comparison or argument list the token at `at` stands
    /// in — `o.user_id` for the `=` of `o.user_id = $1` — and whether a `$n`
    /// stands there too. What a parenthesis follows is left out: a function's
    /// name, or `IN`.
    pub(super) fn operands(&self, at: usize) -> (Vec<Vec<String>>, bool) {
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
    pub(super) fn arguments(&self, open: usize) -> (Vec<Vec<String>>, bool) {
        let mut depth = 0usize;
        let close = (open..self.tokens.len()).find(|at| {
            if self.symbol(*at, '(') {
                depth += 1;
            } else if self.symbol(*at, ')') {
                depth = depth.saturating_sub(1);
            }
            depth == 0
        });
        self.names_in(open + 1, close.unwrap_or(self.tokens.len()))
    }

    fn names_in(&self, from: usize, to: usize) -> (Vec<Vec<String>>, bool) {
        let (mut names, mut param, mut i) = (Vec::new(), false, from);
        while i < to {
            param |= self.tokens[i].kind == Kind::Param;
            if self.tokens[i].name().is_none() {
                i += 1;
                continue;
            }
            let (chain, after) = self.chain(i);
            if names.len() < MAX_NAMES && !self.symbol(after, '(') && !names.contains(&chain) {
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
            if self.symbol(at, back) {
                depth += 1;
            } else if self.symbol(at, out) {
                match depth.checked_sub(1) {
                    Some(less) => depth = less,
                    None if at > 0 && self.keyword(at - 1, "in") => {}
                    None => return Some(at),
                }
            } else if depth == 0 && self.ends_expression(at) {
                return Some(at);
            }
        }
        None
    }

    fn ends_expression(&self, at: usize) -> bool {
        self.tokens.get(at).is_some_and(|token| {
            matches!(&token.kind, Kind::Name { text, quoted: false }
                if is_keyword(text) || matches!(text.as_str(), "and" | "or" | "not" | "as" | "by"))
        })
    }

    pub(super) fn keyword(&self, at: usize, keyword: &str) -> bool {
        self.tokens.get(at).is_some_and(|token| token.is(keyword))
    }

    pub(super) fn symbol(&self, at: usize, symbol: char) -> bool {
        self.tokens
            .get(at)
            .is_some_and(|token| token.is_symbol(symbol))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    /// For one statement at the length cap in a debug build on a loaded
    /// machine.
    pub(in super::super) const SOON: Duration = Duration::from_secs(1);

    /// `head`, then as many different names as fit the guard's 64 KiB with
    /// `tail`; none is a keyword, which would end the list.
    pub(in super::super) fn at_the_cap(head: &str, tail: &str) -> String {
        let letters = || 'a'..='z';
        let names = letters().flat_map(|a| {
            letters().flat_map(move |b| letters().map(move |c| format!("{a}{b}{c}")))
        });
        let names = names
            .filter(|name| !is_keyword(name) && !matches!(name.as_str(), "and" | "not"))
            .map(|name| format!(",{name}"));
        let room = 64 * 1024 - head.len() - tail.len();
        let names: String = names.take(room / 4).collect();
        format!("{head}{names}{tail}")
    }

    fn around(sql: &str, marker: &str) -> (Vec<String>, bool) {
        let statement = Statement::read(sql);
        let position = sql.find(marker).expect("marker") + 1;
        let at = statement.token_at(sql, position).expect("a token");
        let (names, param) = statement.operands(at);
        (names.iter().map(|name| name.join(".")).collect(), param)
    }

    #[test]
    fn operands_are_those_of_the_comparison_pointed_at() {
        for (sql, marker, names, param) in [
            (
                "SELECT a FROM t WHERE x = 1 AND o.user_id = $1 OR y = 2",
                "= $1",
                vec!["o.user_id"],
                true,
            ),
            (
                "SELECT a FROM t WHERE (lower(status) IN ('new', 'zzz')) ORDER BY b",
                "'zzz'",
                vec!["status"],
                false,
            ),
            (
                "SELECT round(avg(o.total), 2), b FROM o",
                "avg",
                vec!["o.total"],
                false,
            ),
            (
                "SELECT 1 FROM a JOIN b ON a.x = b.y WHERE c",
                "= b",
                vec!["a.x", "b.y"],
                false,
            ),
        ] {
            let want = (names.into_iter().map(str::to_owned).collect(), param);
            assert_eq!(around(sql, marker), want, "{sql}");
        }
    }

    /// As many names as a statement at the guard's length cap has room for,
    /// compared pair by pair, took a worker seconds in any build.
    #[test]
    fn the_longest_list_of_operands_is_read_soon() {
        let sql = at_the_cap("SELECT coalesce('x'::int", "");
        let statement = Statement::read(&sql);
        let started = Instant::now();
        let (names, param) = statement.operands(3);
        assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
        assert_eq!((names.len(), param), (MAX_NAMES, false));
        // A placeholder past the last name taken still counts.
        let sql = at_the_cap("SELECT coalesce('x'::int", ", $1)");
        assert!(Statement::read(&sql).operands(3).1);
    }

    #[test]
    fn a_position_is_counted_in_characters() {
        let sql = "SELECT 'é', bad FROM t";
        let statement = Statement::read(sql);
        let at = statement.token_at(sql, 13).expect("a token");
        assert_eq!(statement.chain(at).0, ["bad"]);
        assert_eq!(statement.token_at(sql, 14), None);
        assert_eq!(statement.token_at(sql, 0), None);
    }

    #[test]
    fn an_output_name_is_not_a_table_alias() {
        let statement = Statement::read("SELECT count(*) AS n FROM t AS x WHERE n > 1");
        assert!(statement.names_output("n"));
        assert!(!statement.names_output("x") && !statement.names_output("t"));
    }
}
