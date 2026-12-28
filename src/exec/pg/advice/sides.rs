//! What a refused operator, cast or function was given, as the statement spells
//! it: only what is one plain name or a `$n`, for the rest has no short name.

use super::scan::{Kind, Name};
use super::statement::Statement;

/// Stands for one that has no short name: it needs the parentheses to be cast.
pub(super) const EXPRESSION: &str = "(...)";

/// What stands around the place refused.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Sides {
    pub(super) left: Option<String>,
    /// Of `ANY ($1)`, what the parentheses hold.
    pub(super) right: Option<String>,
    /// Whether that is so: an array, of the type the server names.
    pub(super) of_array: bool,
    /// What an `IN` is given.
    pub(super) list: Option<List>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum List {
    /// `IN ($1)`: that parameter, which is the right side.
    OfOne,
    /// Of several, of what is no parameter, or behind a `NOT`: what mends one
    /// of them is not known to mend them all, or to leave the `NOT` as it is.
    Other,
}

impl Sides {
    /// The left one, cast to `to`, and the right one.
    pub(super) fn left_as(&self, to: &str) -> String {
        format!("{}::{to}", self.left.as_deref().unwrap_or(EXPRESSION))
    }

    pub(super) fn right_as(&self, to: &str) -> String {
        let array = if self.of_array { "[]" } else { "" };
        format!(
            "{}::{to}{array}",
            self.right.as_deref().unwrap_or(EXPRESSION)
        )
    }
}

impl Statement {
    /// Around the operator or the `::` refused. The value a `CAST (` has is its
    /// left one.
    pub(super) fn sides(&self) -> Sides {
        let Some(at) = self.refused else {
            return Sides::default();
        };
        if self.is_keyword_at(at, "cast") {
            let value = self.plain(at + 2);
            let value = value.filter(|(_, after)| self.is_keyword_at(*after, "as"));
            return Sides {
                left: value.map(|(spelled, _)| spelled),
                ..Sides::default()
            };
        }
        let mut right = at;
        while self.is_of_operator(right) {
            right += 1;
        }
        let of_array = ["any", "all", "some"]
            .iter()
            .any(|word| self.is_keyword_at(right, word))
            && self.is_symbol_at(right + 1, '(');
        let list = self.is_in_list(right).then(|| self.list(at, right));
        let right = match list {
            Some(List::OfOne) => self.plain(right + 1),
            _ => self.plain(right + if of_array { 2 } else { 0 }),
        };
        let right = right.filter(|(_, after)| self.is_over(*after));
        Sides {
            left: self.plain_before(at),
            right: right.map(|(spelled, _)| spelled),
            of_array,
            list,
        }
    }

    /// The arguments between the parenthesis at `open` and its counterpart, by
    /// the commas between them.
    pub(super) fn spelled_arguments(&self, open: usize) -> Vec<Option<String>> {
        let close = self.closed(open);
        let mut depth = 0usize;
        let mut starts = vec![open + 1];
        for at in open + 1..close {
            if self.is_symbol_at(at, '(') || self.is_symbol_at(at, '[') {
                depth += 1;
            } else if self.is_symbol_at(at, ')') || self.is_symbol_at(at, ']') {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && self.is_symbol_at(at, ',') {
                starts.push(at + 1);
            }
        }
        let ends = starts.iter().skip(1).map(|next| next - 1).chain([close]);
        let whole = |(start, end): (&usize, usize)| {
            let (spelled, after) = self.plain(*start)?;
            (after == end).then_some(spelled)
        };
        starts.iter().zip(ends).map(whole).collect()
    }

    /// The name or `$n` at `at`, and the token after it.
    fn plain(&self, at: usize) -> Option<(String, usize)> {
        if let Kind::Param(number) = self.tokens.get(at)?.kind {
            return Some((format!("${number}"), at + 1));
        }
        let (chain, after) = self.chain(at);
        let parts: Vec<String> = chain.iter().map(Name::spelled).collect();
        (!parts.is_empty()).then(|| (parts.join("."), after))
    }

    /// Whether `at` opens the list of an `IN`.
    fn is_in_list(&self, at: usize) -> bool {
        self.is_symbol_at(at, '(') && self.follows(at, "in")
    }

    /// The list that opens at `open`, of the `IN` or `NOT IN` refused at `at`.
    fn list(&self, at: usize, open: usize) -> List {
        let param = self.tokens.get(open + 1).map(|token| &token.kind);
        let of_one = matches!(param, Some(Kind::Param(_))) && self.is_symbol_at(open + 2, ')');
        if of_one && open == at + 1 && !self.follows(at, "not") {
            List::OfOne
        } else {
            List::Other
        }
    }

    /// The one that ends right before `at`, unless it is only the end of an
    /// expression.
    fn plain_before(&self, at: usize) -> Option<String> {
        let mut start = at.checked_sub(1)?;
        while start >= 2
            && self.is_symbol_at(start - 1, '.')
            && self.tokens[start - 2].name().is_some()
        {
            start -= 2;
        }
        // Before an operator that stands before its operand is a keyword.
        let whole = !self.ends_expression(start) && self.starts_operand(start.checked_sub(1)?);
        let (spelled, after) = self.plain(start).filter(|_| whole)?;
        (after == at).then_some(spelled)
    }

    /// Whether an operand can start right behind the token at `at`, and is not
    /// itself one of a longer expression.
    fn starts_operand(&self, at: usize) -> bool {
        self.is_symbol_at(at, '(')
            || self.is_symbol_at(at, ',')
            || self.is_keyword_at(at, "not")
            || self.ends_expression(at)
    }

    fn is_over(&self, at: usize) -> bool {
        at >= self.tokens.len()
            || self.is_symbol_at(at, ')')
            || self.is_symbol_at(at, ',')
            || self.is_symbol_at(at, ';')
            || self.ends_expression(at)
    }

    /// Whether the token at `at` is part of an operator: one of its characters
    /// or words.
    fn is_of_operator(&self, at: usize) -> bool {
        let symbol = |c: char| "+-*/<>=~!@#%^&|`?".contains(c);
        let token = self.tokens.get(at);
        token.is_some_and(|token| matches!(token.kind, Kind::Symbol(c) if symbol(c)))
            || self.is_operator(at)
    }
}

#[cfg(test)]
mod tests {
    use super::super::statement::tests::refused_at_mark;
    use super::List;

    #[test]
    fn only_a_whole_operand_is_spelled() {
        for (sql, left, right) in [
            ("SELECT 1 FROM t WHERE o.id @= $1", "o.id", "$1"),
            (
                r#"SELECT 1 FROM t WHERE "User".id @<> x AND y"#,
                r#""User".id"#,
                "x",
            ),
            ("SELECT 1 FROM t WHERE NOT id @LIKE 'x%'", "id", ""),
            ("SELECT 1 FROM t WHERE id @NOT LIKE x", "id", "x"),
            ("SELECT id @->> 'a' FROM t", "id", ""),
            // Of these the server names the type of the whole.
            ("SELECT 1 FROM t WHERE a + b @= c + d", "", ""),
            ("SELECT 1 FROM t WHERE a::text @= lower(b)", "", ""),
            ("SELECT 1 FROM t WHERE lower(a) @= b.c::text", "", ""),
            ("SELECT @- a FROM t", "", "a"),
            ("SELECT t.at@::int FROM t", "t.at", ""),
            ("SELECT @CAST(t.at AS int) FROM t", "t.at", ""),
            ("SELECT @CAST(a + b AS int) FROM t", "", ""),
        ] {
            let sides = refused_at_mark(sql).sides();
            let spelled = |side: Option<String>| side.unwrap_or_default();
            assert!(!sides.of_array, "{sql}");
            assert_eq!(
                (spelled(sides.left), spelled(sides.right)),
                (left.to_owned(), right.to_owned()),
                "{sql}"
            );
        }
        let sides = refused_at_mark("SELECT 1 FROM t WHERE id @= ANY ($2)").sides();
        assert_eq!((sides.right.as_deref(), sides.of_array), (Some("$2"), true));
    }

    #[test]
    fn a_list_is_of_one_only_when_nothing_else_is_in_it() {
        for (sql, right, list) in [
            ("SELECT 1 FROM t WHERE id @IN ($2)", Some("$2"), List::OfOne),
            (
                "SELECT 1 FROM t WHERE NOT id @IN ($2) AND a",
                Some("$2"),
                List::OfOne,
            ),
            ("SELECT 1 FROM t WHERE id @NOT IN ($2)", None, List::Other),
            ("SELECT 1 FROM t WHERE id NOT @IN ($2)", None, List::Other),
            (
                "SELECT 1 FROM t WHERE id @NOT IN ($2, $3)",
                None,
                List::Other,
            ),
            ("SELECT 1 FROM t WHERE id @IN ($2, $3)", None, List::Other),
            ("SELECT 1 FROM t WHERE id @IN ($2::text)", None, List::Other),
            ("SELECT 1 FROM t WHERE id @IN ('a')", None, List::Other),
            (
                "SELECT 1 FROM t WHERE id @IN (SELECT a FROM b)",
                None,
                List::Other,
            ),
        ] {
            let sides = refused_at_mark(sql).sides();
            assert_eq!(
                (sides.right.as_deref(), sides.list),
                (right, Some(list)),
                "{sql}"
            );
        }
        let sides = refused_at_mark("SELECT 1 FROM t WHERE id @= $1").sides();
        assert_eq!(sides.list, None);
    }

    #[test]
    fn arguments_are_told_apart_by_their_commas() {
        let sql = "SELECT @f(a.b, (c), g(d, e), $1, x[1, 2], h::int, i) FROM t";
        let statement = refused_at_mark(sql);
        let open = statement.refused.expect("a function") + 1;
        let some = |name: &str| Some(name.to_owned());
        assert_eq!(
            statement.spelled_arguments(open),
            [some("a.b"), None, None, some("$1"), None, None, some("i")]
        );
        let statement = refused_at_mark("SELECT @f() FROM t");
        let open = statement.refused.expect("a function") + 1;
        assert_eq!(statement.spelled_arguments(open), [None]);
    }
}
