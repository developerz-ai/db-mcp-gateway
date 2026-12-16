//! A confined query holds exactly one selector, and it names the namespace.

use super::*;

fn matcher(label: &str, op: MatchOp, value: &str) -> Matcher {
    Matcher {
        label: label.into(),
        op,
        value: value.into(),
    }
}

fn parts(metric: &str) -> MetricParts<'_> {
    MetricParts {
        metric,
        matchers: &[],
        function: None,
        window_s: 300,
        aggregate: None,
        by: &[],
    }
}

/// The query with every quoted string taken out, as a tokenizer would see it.
fn outside_strings(query: &str) -> String {
    let (mut out, mut inside, mut escaped) = (String::new(), false, false);
    for c in query.chars() {
        match c {
            _ if escaped => escaped = false,
            '\\' if inside => escaped = true,
            '"' => inside = !inside,
            c if !inside => out.push(c),
            _ => {}
        }
    }
    assert!(!inside, "unterminated string in {query}");
    out
}

#[test]
fn the_parts_become_one_confined_query() {
    let by = ["pod".to_string()];
    let matchers = [matcher("app", MatchOp::Regex, "web|api")];
    let query = metric_query(
        "web",
        MetricParts {
            matchers: &matchers,
            function: Some(RangeFunction::Rate),
            aggregate: Some(Aggregate::Sum),
            by: &by,
            ..parts("http_requests_total")
        },
    );
    assert_eq!(
        query.as_deref(),
        Ok(
            r#"sum by (pod) (rate(http_requests_total{namespace="web",exported_namespace=~"|web",app=~"web|api"}[300s]))"#
        )
    );
    assert_eq!(
        log_query("web", &[], &["panic \"x\"".into()], &["debug".into()]).as_deref(),
        Ok(r#"{namespace="web"} |= "panic \"x\"" != "debug""#)
    );
}

#[test]
fn a_part_that_is_not_what_it_claims_is_refused() {
    for metric in [
        "",
        "up or up",
        "up{namespace=\"other\"}",
        "1up",
        "up[5m]",
        "sum(up)",
        "up#",
        "a-b",
        "é",
    ] {
        assert!(metric_query("web", parts(metric)).is_err(), "{metric:?}");
    }
    assert!(metric_query("web", parts("job:up:rate5m")).is_ok());
    for label in ["namespace", "", "a=\"b\"}", "1a", "a b"] {
        let matchers = [matcher(label, MatchOp::Equal, "x")];
        assert!(selector("web", None, &matchers).is_err(), "{label:?}");
    }
    let by = ["pod) (up".to_string()];
    let smuggled = MetricParts {
        by: &by,
        aggregate: Some(Aggregate::Sum),
        ..parts("up")
    };
    assert!(metric_query("web", smuggled).is_err());
}

proptest::proptest! {
    /// Whatever text the caller sends, it stays inside its string: outside
    /// the strings there is one selector, and it opens with the namespace.
    #[test]
    fn no_text_escapes_its_string(values in proptest::collection::vec(".{0,24}", 1..5)) {
        let matchers: Vec<Matcher> =
            values.iter().map(|v| matcher("app", MatchOp::Equal, v)).collect();
        let query = log_query("web", &matchers, &values, &values).unwrap();
        let confined = query.starts_with(r#"{namespace="web","#);
        proptest::prop_assert!(confined);
        let shape = outside_strings(&query);
        proptest::prop_assert_eq!(shape.matches('{').count(), 1);
        proptest::prop_assert_eq!(shape.matches('}').count(), 1);
        proptest::prop_assert!(!shape.contains(" or "));
    }
}
