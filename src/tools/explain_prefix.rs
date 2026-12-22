//! The `EXPLAIN` an agent writes in front of the statement it hands to
//! `explain`. The adapter adds its own, and Postgres refuses two in a row, so
//! the caller's is taken off first.
//!
//! What is left goes through the SQL guard whole: nothing here decides what
//! may run, only where the statement starts.

use std::borrow::Cow;

/// Every option Postgres' `EXPLAIN (…)` takes. Anything else in the
/// parenthesis is the statement itself: `EXPLAIN (SELECT 1)`.
const OPTIONS: [&str; 13] = [
    "ANALYZE",
    "ANALYSE",
    "VERBOSE",
    "COSTS",
    "SETTINGS",
    "GENERIC_PLAN",
    "BUFFERS",
    "SERIALIZE",
    "WAL",
    "TIMING",
    "SUMMARY",
    "MEMORY",
    "FORMAT",
];

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Explained<'a> {
    /// The statement behind the prefix. The prefix is blanked, not cut, so a
    /// position in here is the same position in what the caller sent.
    pub statement: Cow<'a, str>,
    /// The prefix asked for `ANALYZE`.
    pub analyze: bool,
}

impl Explained<'_> {
    pub fn had_prefix(&self) -> bool {
        matches!(self.statement, Cow::Owned(_))
    }
}

pub(super) fn strip_explain(sql: &str) -> Explained<'_> {
    let Some((analyze, statement)) = behind_explain(sql) else {
        return Explained {
            statement: Cow::Borrowed(sql),
            analyze: false,
        };
    };
    let prefix = &sql[..sql.len() - statement.len()];
    let mut blanked: String = prefix
        .chars()
        .map(|c| if c == '\n' { c } else { ' ' })
        .collect();
    blanked.push_str(statement);
    Explained {
        statement: Cow::Owned(blanked),
        analyze,
    }
}

/// Whether the prefix analyzes, and the text after it. `None` without one.
fn behind_explain(sql: &str) -> Option<(bool, &str)> {
    let rest = keyword(skip_blanks(sql), "EXPLAIN")?;
    if let Some((analyze, statement)) = parenthesised(rest) {
        return Some((analyze, statement));
    }
    let analyzed = keyword(rest, "ANALYZE").or_else(|| keyword(rest, "ANALYSE"));
    let after = analyzed.unwrap_or(rest);
    let statement = keyword(after, "VERBOSE").unwrap_or(after);
    Some((analyzed.is_some(), statement))
}

/// `(ANALYZE, FORMAT JSON) …`, when every item in the parenthesis is an
/// option. No option value nests one.
fn parenthesised(text: &str) -> Option<(bool, &str)> {
    let (options, statement) = text.strip_prefix('(')?.split_once(')')?;
    let mut analyze = false;
    for option in options.split(',') {
        let mut words = option.split_whitespace();
        let name = words.next()?;
        if !OPTIONS.iter().any(|known| known.eq_ignore_ascii_case(name)) {
            return None;
        }
        if name.eq_ignore_ascii_case("ANALYZE") || name.eq_ignore_ascii_case("ANALYSE") {
            analyze = !words.next().is_some_and(is_off);
        }
    }
    Some((analyze, statement))
}

fn is_off(value: &str) -> bool {
    ["false", "off", "0"]
        .iter()
        .any(|off| value.eq_ignore_ascii_case(off))
}

/// `text` past the whole word `word` and the blanks after it.
fn keyword<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    let rest = &text[word.len()..];
    let whole = !rest.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '.'));
    (head.eq_ignore_ascii_case(word) && whole).then(|| skip_blanks(rest))
}

/// `text` past its leading whitespace and comments.
fn skip_blanks(text: &str) -> &str {
    let mut rest = text.trim_start();
    loop {
        let comment = if let Some(line) = rest.strip_prefix("--") {
            line.split_once('\n').map(|(_, after)| after)
        } else if let Some(block) = rest.strip_prefix("/*") {
            block.split_once("*/").map(|(_, after)| after)
        } else {
            None
        };
        match comment {
            Some(after) => rest = after.trim_start(),
            None => return rest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statement without its blanked prefix, and `analyze`.
    fn stripped(sql: &str) -> (String, bool) {
        let explained = strip_explain(sql);
        assert!(explained.had_prefix(), "{sql}");
        assert_eq!(
            explained.statement.chars().count(),
            sql.chars().count(),
            "a position must mean the same in both: {sql}"
        );
        assert_eq!(
            explained.statement.matches('\n').count(),
            sql.matches('\n').count(),
            "{sql}"
        );
        let statement = explained.statement.trim_start().to_owned();
        (statement, explained.analyze)
    }

    #[test]
    fn the_callers_own_explain_comes_off() {
        for (sql, analyze) in [
            ("EXPLAIN SELECT 1", false),
            ("explain\n  SELECT 1", false),
            ("  -- plan é\nEXPLAIN SELECT 1", false),
            ("/* plan */ EXPLAIN /* it */ SELECT 1", false),
            ("EXPLAIN VERBOSE SELECT 1", false),
            ("EXPLAIN ANALYZE SELECT 1", true),
            ("EXPLAIN ANALYSE VERBOSE SELECT 1", true),
            ("EXPLAIN (FORMAT JSON) SELECT 1", false),
            ("EXPLAIN (ANALYZE, BUFFERS) SELECT 1", true),
            ("EXPLAIN(analyze true,format json)SELECT 1", true),
            ("EXPLAIN (ANALYZE false, COSTS off) SELECT 1", false),
        ] {
            assert_eq!(stripped(sql), ("SELECT 1".to_owned(), analyze), "{sql}");
        }
    }

    #[test]
    fn a_parenthesised_statement_is_not_options() {
        let sql = "EXPLAIN (SELECT 1) UNION (SELECT 2)";
        let (statement, analyze) = stripped(sql);
        assert_eq!(statement, "(SELECT 1) UNION (SELECT 2)");
        assert!(!analyze);
    }

    /// Only one comes off: a second is the caller's error to be told of.
    #[test]
    fn one_prefix_is_taken_off() {
        assert_eq!(stripped("EXPLAIN EXPLAIN SELECT 1").0, "EXPLAIN SELECT 1");
    }

    #[test]
    fn any_other_text_is_left_alone() {
        for sql in [
            "SELECT 1",
            "",
            "EXPLAI",
            "explained",
            "SELECT 'EXPLAIN SELECT 1'",
            "-- EXPLAIN SELECT 1",
            "/* EXPLAIN",
            "é",
        ] {
            let left = strip_explain(sql);
            assert!(!left.had_prefix(), "{sql}");
            assert_eq!(left.statement, sql);
        }
    }

    proptest::proptest! {
        /// Whatever comes in, the text behind the prefix is a suffix of it.
        #[test]
        fn what_is_left_is_the_end_of_what_came_in(
            sql in "(EXPLAIN|explain)?[ (]{0,2}(ANALYZE|VERBOSE|FORMAT)?[ ,)]{0,2}\\PC{0,20}"
        ) {
            let left = strip_explain(&sql);
            let statement = left.statement.trim_start_matches([' ', '\n']);
            proptest::prop_assert!(sql.ends_with(statement));
            proptest::prop_assert_eq!(left.statement.chars().count(), sql.chars().count());
        }
    }
}
