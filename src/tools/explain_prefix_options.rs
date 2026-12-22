//! The options in `EXPLAIN (…)`. They are dropped with the prefix, so Postgres
//! never sees one that it would refuse the statement for: that is done here.

use super::{skip_blanks, word};

/// What an option that is on or off takes. Postgres takes some of it in quotes
/// too; here nothing is.
const SWITCH: &[&str] = &["", "true", "on", "1", "false", "off", "0"];

/// The options every supported Postgres takes in `EXPLAIN (…)`, and their
/// values. Later ones (GENERIC_PLAN of 16, SERIALIZE and MEMORY of 17) are
/// unknown here: which version the target has is not.
const OPTIONS: [(&str, &[&str]); 9] = [
    ("ANALYZE", SWITCH),
    ("VERBOSE", SWITCH),
    ("COSTS", SWITCH),
    ("SETTINGS", SWITCH),
    ("BUFFERS", SWITCH),
    ("WAL", SWITCH),
    ("TIMING", SWITCH),
    ("SUMMARY", SWITCH),
    ("FORMAT", &["text", "xml", "json", "yaml"]),
];

/// `(ANALYZE, FORMAT JSON) …`. `None` when the parenthesis is the statement's
/// own, or no option is where one should be: the guard refuses that. `Err`
/// says what is wrong with an option.
pub(super) fn parenthesised(text: &str) -> Result<Option<(bool, &str)>, String> {
    let Some(mut rest) = text.strip_prefix('(') else {
        return Ok(None);
    };
    let mut on = Vec::new();
    let mut place = 0;
    loop {
        place += 1;
        let Some((name, after)) = word(skip_blanks(rest)) else {
            return Ok(None);
        };
        let is = |other: &str| other.eq_ignore_ascii_case(name);
        if ["SELECT", "VALUES", "WITH", "TABLE"].into_iter().any(is) {
            return Ok(None);
        }
        let meant = |option: &str| is(option) || (option == "ANALYZE" && is("ANALYSE"));
        let Some(&(name, values)) = OPTIONS.iter().find(|(option, _)| meant(option)) else {
            // By its place: what was typed there can be anything.
            let known = OPTIONS.map(|(option, _)| option).join(", ");
            return Err(format!("EXPLAIN option {place} is none of {known}"));
        };
        let after = skip_blanks(after);
        let (value, after) = word(after).unwrap_or(("", after));
        let (value, after) = (value.to_ascii_lowercase(), skip_blanks(after));
        if !values.contains(&value.as_str()) || !after.starts_with([',', ')']) {
            let values = values.join(" ");
            let values = values.trim_start();
            return Err(format!(
                "the EXPLAIN option {name} takes one of: {values}; without quotes"
            ));
        }
        // Given twice, the last one counts.
        on.retain(|earlier| *earlier != name);
        if !matches!(value.as_str(), "false" | "off" | "0") {
            on.push(name);
        }
        if let Some(statement) = after.strip_prefix(')') {
            let analyze = on.contains(&"ANALYZE");
            if let Some(name) = on.iter().find(|name| ["WAL", "TIMING"].contains(name))
                && !analyze
            {
                return Err(format!("the EXPLAIN option {name} needs ANALYZE"));
            }
            return Ok(Some((analyze, skip_blanks(statement))));
        }
        rest = &after[1..];
    }
}
