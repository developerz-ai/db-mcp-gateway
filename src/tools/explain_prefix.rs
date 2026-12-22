//! The `EXPLAIN` an agent writes in front of the statement it hands to
//! `explain`. The adapter adds its own, and Postgres refuses two in a row, so
//! the caller's is taken off first.
//!
//! What is left goes through the SQL guard whole: nothing here decides what
//! may run, only where the statement starts. That has to be where Postgres
//! has it start, or the audit row's `sql` is not what ran: comments and blanks
//! are Postgres' own, and options written in a way this does not read are left
//! to the guard, which refuses them as no statement.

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

/// `(ANALYZE, FORMAT JSON) …`. `None` when the parenthesis is the statement's
/// own, and for any other spelling of an option: `"off"`, `$$off$$`, `- 0`.
fn parenthesised(text: &str) -> Option<(bool, &str)> {
    let mut rest = text.strip_prefix('(')?;
    let mut analyze = false;
    loop {
        let (name, after) = word(skip_blanks(rest))?;
        if !OPTIONS.iter().any(|known| known.eq_ignore_ascii_case(name)) {
            return None;
        }
        let (value, after) = option_value(skip_blanks(after))?;
        if name.eq_ignore_ascii_case("ANALYZE") || name.eq_ignore_ascii_case("ANALYSE") {
            // Given twice, the last one counts.
            analyze = is_on(value)?;
        }
        let after = skip_blanks(after);
        if let Some(statement) = after.strip_prefix(')') {
            return Some((analyze, skip_blanks(statement)));
        }
        rest = after.strip_prefix(',')?;
    }
}

/// The value at the start of `text`, a word or a number, out of its single
/// quotes, and what follows it. Empty for an option without one.
fn option_value(text: &str) -> Option<(&str, &str)> {
    let Some(quoted) = text.strip_prefix('\'') else {
        return Some(word(text).unwrap_or(("", text)));
    };
    let (value, after) = word(quoted)?;
    Some((value, after.strip_prefix('\'')?))
}

/// The switch `value` is, `None` for what Postgres refuses as one.
fn is_on(value: &str) -> Option<bool> {
    let is = |spellings: &[&str]| spellings.iter().any(|s| value.eq_ignore_ascii_case(s));
    if is(&["", "true", "on", "1"]) {
        Some(true)
    } else if is(&["false", "off", "0"]) {
        Some(false)
    } else {
        None
    }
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
            ("EXPLAIN (ANALYZE 'off') SELECT 1", false),
            ("EXPLAIN (ANALYZE 'TRUE', FORMAT 'json') SELECT 1", true),
            ("EXPLAIN (ANALYZE, ANALYZE off) SELECT 1", false),
            ("EXPLAIN (ANALYZE /* on, ) */ 0) SELECT 1", false),
            ("EXPLAIN (-- all\n ANALYZE) -- of it\n SELECT 1", true),
            ("/* a /* b */ c */ EXPLAIN /**/ ANALYZE SELECT 1", true),
        ] {
            assert_eq!(stripped(sql), ("SELECT 1".to_owned(), analyze), "{sql}");
        }
    }

    /// Postgres reads each in a way of its own, or not at all. None may be
    /// taken for a plain statement behind options: what is left starts at the
    /// parenthesis, which the guard refuses.
    #[test]
    fn options_in_another_spelling_are_not_guessed_at() {
        for options in [
            "(ANALYZE \"off\")",
            "(ANALYZE $$off$$)",
            "(ANALYZE 'o'\n'ff')",
            "(ANALYZE 'off)",
            "(ANALYZE - 0)",
            "(ANALYZE perhaps)",
            "(ANALYZE off on)",
            "(\"analyze\" off)",
            "(ANALYZE /*) SELECT 2 -- */ off",
            "(ANALYZE",
            "(ANALYZE,)",
            "()",
        ] {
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
