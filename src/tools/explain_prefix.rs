//! The `EXPLAIN` an agent writes in front of the statement it hands to
//! `explain`. The adapter adds its own, and Postgres refuses two in a row, so
//! the caller's is taken off first.
//!
//! What is left goes through the SQL guard whole: nothing here decides what
//! may run, only where the statement starts. That has to be where Postgres
//! has it start, or the audit row's `sql` is not what ran: comments and blanks
//! are Postgres' own, and an option this does not read is refused.

use std::borrow::Cow;

#[path = "explain_prefix_options.rs"]
mod options;
use options::parenthesised;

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

/// `Err` names the option the statement must not run without.
pub(super) fn strip_explain(sql: &str) -> Result<Explained<'_>, String> {
    let Some((analyze, statement)) = behind_explain(sql)? else {
        return Ok(Explained {
            statement: Cow::Borrowed(sql),
            analyze: false,
        });
    };
    let prefix = &sql[..sql.len() - statement.len()];
    let mut blanked: String = prefix
        .chars()
        .map(|c| if c == '\n' { c } else { ' ' })
        .collect();
    blanked.push_str(statement);
    Ok(Explained {
        statement: Cow::Owned(blanked),
        analyze,
    })
}

/// Whether the prefix analyzes, and the text after it. `None` without one.
fn behind_explain(sql: &str) -> Result<Option<(bool, &str)>, String> {
    let Some(rest) = keyword(skip_blanks(sql), "EXPLAIN") else {
        return Ok(None);
    };
    if let Some(behind) = parenthesised(rest)? {
        return Ok(Some(behind));
    }
    let analyzed = keyword(rest, "ANALYZE").or_else(|| keyword(rest, "ANALYSE"));
    let after = analyzed.unwrap_or(rest);
    let statement = keyword(after, "VERBOSE").unwrap_or(after);
    Ok(Some((analyzed.is_some(), statement)))
}

/// The word at the start of `text`, and what follows it.
fn word(text: &str) -> Option<(&str, &str)> {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    (end > 0).then(|| text.split_at(end))
}

/// `text` past the whole word `word` and the blanks after it.
fn keyword<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let head = text.get(..word.len())?;
    let rest = &text[word.len()..];
    // To Postgres every character past ASCII is a letter.
    let goes_on =
        |c: char| c.is_ascii_alphanumeric() || !c.is_ascii() || matches!(c, '_' | '$' | '.');
    (head.eq_ignore_ascii_case(word) && !rest.starts_with(goes_on)).then(|| skip_blanks(rest))
}

/// `text` past its leading whitespace and comments, as Postgres reads them.
fn skip_blanks(text: &str) -> &str {
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let after = if let Some(line) = rest.strip_prefix("--") {
            line.find(['\n', '\r']).map(|end| &line[end..])
        } else if let Some(block) = rest.strip_prefix("/*") {
            past_block_comment(block)
        } else {
            None
        };
        match after {
            Some(after) => rest = after,
            None => return rest,
        }
    }
}

/// `text`, which is inside of a block comment, past its end. They nest.
fn past_block_comment(text: &str) -> Option<&str> {
    let mut depth = 1;
    let mut at = 0;
    while depth > 0 {
        match text.as_bytes().get(at..at + 2)? {
            b"/*" => (depth, at) = (depth + 1, at + 2),
            b"*/" => (depth, at) = (depth - 1, at + 2),
            _ => at += 1,
        }
    }
    text.get(at..)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The statement without its blanked prefix, and `analyze`.
    fn stripped(sql: &str) -> (String, bool) {
        let explained = strip_explain(sql).expect(sql);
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
            ("EXPLAIN (ANALYSE 1, WAL, TIMING off) SELECT 1", true),
            ("EXPLAIN (ANALYZE, ANALYZE off) SELECT 1", false),
            ("EXPLAIN (ANALYZE /* on, ) */ 0) SELECT 1", false),
            ("EXPLAIN (-- all\n ANALYZE) -- of it\n SELECT 1", true),
            ("/* a /* b */ c */ EXPLAIN /**/ ANALYZE SELECT 1", true),
        ] {
            assert_eq!(stripped(sql), ("SELECT 1".to_owned(), analyze), "{sql}");
        }
    }

    /// Dropping one would run a statement that Postgres refuses, or read it in
    /// another way than Postgres does.
    #[test]
    fn an_option_that_is_not_understood_is_refused_by_name_or_place() {
        for (options, named) in [
            ("(FORMAT bogus)", "FORMAT"),
            ("(ANALYZE, FORMAT bogus)", "FORMAT"),
            ("(FORMAT bogus, FORMAT json)", "FORMAT"),
            ("(ANALYZE, FORMAT)", "FORMAT"),
            ("(ANALYZE, COSTS maybe)", "COSTS"),
            ("(ANALYZE, BOGUS)", "option 2"),
            ("(BOGUS)", "option 1"),
            // Not in every supported version.
            ("(GENERIC_PLAN)", "option 1"),
            ("(ANALYZE, SERIALIZE)", "option 2"),
            ("(MEMORY off)", "option 1"),
            ("(ANALYZE, WAL, ANALYZE off)", "WAL"),
            ("(TIMING)", "TIMING"),
            ("(ANALYZE \"off\")", "ANALYZE"),
            ("(ANALYZE $$off$$)", "ANALYZE"),
            ("(ANALYZE 'off')", "ANALYZE"),
            ("(ANALYZE - 0)", "ANALYZE"),
            ("(ANALYZE off on)", "ANALYZE"),
            ("(ANALYZE /*) SELECT 2 -- */ off", "ANALYZE"),
            ("(ANALYZE", "ANALYZE"),
        ] {
            let refused = strip_explain(&format!("EXPLAIN {options} SELECT 1")).expect_err(options);
            assert!(refused.contains(named), "{options}: {refused}");
            assert!(!refused.to_uppercase().contains("BOGUS"), "{refused}");
        }
    }

    /// What is left starts where no option was, which the guard refuses.
    #[test]
    fn what_is_no_option_is_left_to_the_guard() {
        for options in ["(\"analyze\" off)", "(ANALYZE,)", "()"] {
            let (left, analyze) = stripped(&format!("EXPLAIN {options} SELECT 1"));
            assert_eq!(left, format!("{options} SELECT 1"));
            assert!(!analyze, "{options}");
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
            // To Postgres the comment goes on, or the name does.
            "/* /* */ EXPLAIN ANALYZE SELECT * FROM salaries -- */ SELECT 1",
            "/* /* */ EXPLAIN SELECT 1",
            "\u{a0}EXPLAIN SELECT 1",
            "EXPLAIN\u{a0}SELECT 1",
            // This one ends at the carriage return.
            "-- a\rSELECT 1 --\nEXPLAIN SELECT 2",
        ] {
            let left = strip_explain(sql).expect(sql);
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
            let Ok(left) = strip_explain(&sql) else {
                return Ok(());
            };
            let statement = left.statement.trim_start_matches([' ', '\n']);
            proptest::prop_assert!(sql.ends_with(statement));
            proptest::prop_assert_eq!(left.statement.chars().count(), sql.chars().count());
        }
    }
}
