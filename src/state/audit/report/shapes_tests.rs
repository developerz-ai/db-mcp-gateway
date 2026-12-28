use regex::Regex;

use super::*;

/// The first shape `message` has, as the report's query finds it.
fn shape_of(message: &str) -> Option<&'static str> {
    all().find(|shape| {
        let mut rest = Some(message);
        for (at, part) in shape.split('…').enumerate() {
            rest = rest.and_then(|rest| match at {
                0 => rest.strip_prefix(part),
                _ => rest.split_once(part).map(|(_, after)| after),
            });
        }
        rest.is_some()
    })
}

#[test]
fn a_pattern_takes_only_the_hole_for_a_wildcard() {
    assert_eq!(pattern("`a_b` is …% \\n"), r"`a\_b` is %\% \\n%");
}

#[test]
fn no_shape_hides_a_later_one() {
    for shape in all() {
        assert_eq!(shape_of(&shape.replace('…', "x")), Some(shape));
    }
}

/// The tables and errors that a wording is most often added to. Each of their
/// texts must have a shape, or the report counts it as unknown.
#[test]
fn every_wording_of_a_refused_statement_has_a_shape() {
    // `(code, "wording")`, and `raised("code", &[…], "wording")`.
    let pair = r#"\(\s*"?([0-9A-Z]{5}|\d+)"?,(?:\s*&\[[^\]]*\],)?\s*"((?:[^"\\]|\\.)*)""#;
    let error = r#"#\[error\(\s*()"((?:[^"\\]|\\.)*)""#;
    let [pair, error] = [pair, error].map(|form| Regex::new(form).unwrap());
    let continued = Regex::new(r"\\\n\s*").unwrap();
    let interpolated = Regex::new(r"\{[^{}]*\}").unwrap();
    for (source, form, at_least) in [
        (include_str!("../../../exec/pg/wording.rs"), &pair, 60),
        (include_str!("../../../exec/mongo/error.rs"), &pair, 25),
        (
            include_str!("../../../exec/mongo/rejector/reason.rs"),
            &error,
            10,
        ),
        (
            include_str!("../../../exec/redis/rejector/reason.rs"),
            &error,
            9,
        ),
        (include_str!("../../../exec/k8s/error.rs"), &error, 14),
    ] {
        let source = continued.replace_all(source.split("#[cfg(test)]").next().unwrap(), "");
        let mut found = 0;
        for text in form.captures_iter(&source) {
            let words = text[2].replace("\\\"", "\"").replace("\\\\", "\\");
            let message = format!("{} {}", &text[1], interpolated.replace_all(&words, "x"));
            let message = message.trim_start();
            assert!(shape_of(message).is_some(), "no shape for {message:?}");
            found += 1;
        }
        assert!(found >= at_least, "only {found} texts read");
    }
}
