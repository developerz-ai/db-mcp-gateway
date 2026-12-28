//! Which columns a statement can read, all of it and not only the query around
//! the place refused: the type the server names there can come from any other.

use std::collections::BTreeSet;

use super::keywords::starts_query;
use super::scan::Kind;
use super::statement::Statement;

/// Names of one statement the catalog is asked about, its keywords included.
const MAX_ASKED: usize = 256;

impl Statement {
    /// Every name in it, the keywords among them, each behind the one it is
    /// qualified by: a table it reads is one of these. `None` when one of them
    /// is not known here, or they are too many.
    pub(super) fn every_name(&self) -> Option<BTreeSet<(Option<&str>, &str)>> {
        let name = |at: usize| Some(self.tokens.get(at)?.name()?.text.as_str());
        let mut names = BTreeSet::new();
        for (at, token) in self.tokens.iter().enumerate() {
            let qualified = at >= 2 && self.is_symbol_at(at - 1, '.');
            let of = qualified.then(|| name(at - 2)).flatten();
            names.extend(name(at).map(|name| (of, name)));
            if token.kind == Kind::Escaped || names.len() > MAX_ASKED {
                return None;
            }
        }
        Some(names)
    }

    /// Whether every column it reads is named in it: it is one query, of tables
    /// alone, and nothing in it stands for all the columns of one. `false` when
    /// that is not certain.
    pub(super) fn names_every_column(&self) -> bool {
        let all = || 0..self.tokens.len();
        let queries = all().filter(|at| self.word(*at).is_some_and(starts_query));
        let mut sources = self.sources.iter();
        !self.sources.is_empty()
            && sources.all(|source| source.relation.is_some())
            && queries.count() == 1
            && !all().any(|at| self.stands_for_columns(at))
    }

    /// Whether the token at `at` can stand for columns it does not name: any
    /// `*` but that of `count(*)`.
    fn stands_for_columns(&self, at: usize) -> bool {
        let counted = at > 0 && self.is_symbol_at(at - 1, '(') && self.is_symbol_at(at + 1, ')');
        (self.is_symbol_at(at, '*') && !counted)
            || matches!(self.word(at), Some("natural" | "table"))
    }
}

#[cfg(test)]
mod tests {
    use super::super::statement::tests::{SOON, at_the_cap, refused_at_mark};
    use super::*;

    #[test]
    fn every_name_is_told_wherever_it_stands() {
        let names = |sql: &str| {
            let statement = refused_at_mark(sql);
            let names = statement.every_name();
            names.map(|names| {
                let names = names.into_iter();
                let names = names.map(|(of, name)| {
                    format!("{}{name}", of.map_or(String::new(), |of| format!("{of}.")))
                });
                names.collect::<Vec<_>>().join(" ")
            })
        };
        for (sql, want) in [
            (
                "SELECT 1 @WHERE (SELECT salary FROM hr.pay)",
                "from hr salary select where hr.pay",
            ),
            (
                r#"SELECT (NULL::hr."Pay").salary @= 'a b'"#,
                "hr null salary select hr.Pay",
            ),
        ] {
            assert_eq!(names(sql).as_deref(), Some(want), "{sql}");
        }
        assert_eq!(
            names(r#"SELECT (NULL::hr.U&"p\0061y").salary @= 'a'"#),
            None
        );
        let many = |many: usize| {
            let names: Vec<String> = (0..many).map(|at| format!("n{at}")).collect();
            refused_at_mark(&format!("SELECT @f({})", names.join(", ")))
        };
        assert!(many(MAX_ASKED - 2).every_name().is_some());
        assert!(many(MAX_ASKED - 1).every_name().is_none());
    }

    #[test]
    fn a_statement_can_read_columns_it_does_not_name() {
        for sql in [
            "SELECT id, count(*) FROM hr.pay p WHERE p.id @= $1 GROUP BY id",
            "SELECT 1 FROM hr.pay p JOIN hr.staff s ON s.id @= p.id",
            "UPDATE hr.pay SET note = 'x' WHERE id @= $1",
        ] {
            assert!(refused_at_mark(sql).names_every_column(), "{sql}");
        }
        for sql in [
            "SELECT 1 @= 'a'",
            "SELECT 1 FROM hr.pay p WHERE ROW(p.*) @= ROW(1)",
            "SELECT 1 FROM hr.pay p NATURAL JOIN hr.staff s WHERE p.id @= $1",
            "SELECT 1 FROM hr.pay x(a, b) WHERE b @= $1",
            "SELECT 1 FROM hr.pay WHERE id @= (TABLE hr.staff)",
            "SELECT 1 FROM hr.pay WHERE id @= (SELECT salary FROM hr.pay)",
            "SELECT 1 FROM (SELECT salary AS s FROM hr.pay) x WHERE s @= $1",
            "WITH x AS (SELECT salary AS s FROM hr.pay) SELECT 1 FROM x WHERE s @= $1",
            "SELECT 1 FROM hr.f() x WHERE x.s @= $1",
            "INSERT INTO hr.pay VALUES (1, @x)",
        ] {
            assert!(!refused_at_mark(sql).names_every_column(), "{sql}");
        }
    }

    #[test]
    fn a_statement_at_the_cap_is_read_in_one_pass() {
        let statement = refused_at_mark(&at_the_cap("SELECT @f(a", ") FROM t"));
        let started = std::time::Instant::now();
        assert!(statement.every_name().is_none() && statement.names_every_column());
        assert!(started.elapsed() < SOON);
    }
}
