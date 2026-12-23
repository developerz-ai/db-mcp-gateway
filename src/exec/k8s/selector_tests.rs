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
        cluster: None,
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
        log_query("web", None, &[], &["panic \"x\"".into()], &["debug".into()]).as_deref(),
        Ok(r#"{namespace="web"} |= "panic \"x\"" != "debug""#)
    );
}

/// A Loki other clusters share: the server's own label is in the one
/// selector, and the caller can neither drop nor restate it.
#[test]
fn a_shared_backends_query_carries_the_servers_cluster_label() {
    let own = ClusterSelector {
        label: "cluster".into(),
        value: "eu-1".into(),
    };
    assert_eq!(
        log_query("web", Some(&own), &[], &[], &[]).as_deref(),
        Ok(r#"{namespace="web",cluster="eu-1"}"#)
    );
    let restated = [matcher("cluster", MatchOp::Regex, ".*")];
    assert!(log_query("web", Some(&own), &restated, &[], &[]).is_err());
    let metric = MetricParts {
        cluster: Some(&own),
        ..parts("up")
    };
    assert_eq!(
        metric_query("web", metric).as_deref(),
        Ok(r#"up{namespace="web",exported_namespace=~"|web",cluster="eu-1"}"#)
    );
    let restated = MetricParts {
        matchers: &restated,
        ..metric
    };
    assert!(metric_query("web", restated).is_err());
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
        assert!(
            log_query("web", None, &matchers, &[], &[]).is_err(),
            "{label:?}"
        );
    }
    let by = ["pod) (up".to_string()];
    let smuggled = MetricParts {
        by: &by,
        aggregate: Some(Aggregate::Sum),
        ..parts("up")
    };
    assert!(metric_query("web", smuggled).is_err());
}

/// The namespace and the server's own label, said again as they are, change
/// nothing; any other matcher on them is refused with what to do.
#[test]
fn a_matcher_that_only_repeats_the_gateways_is_dropped() {
    let own = ClusterSelector {
        label: "cluster".into(),
        value: "eu-1".into(),
    };
    let repeated = [
        matcher("namespace", MatchOp::Equal, "web"),
        matcher("cluster", MatchOp::Equal, "eu-1"),
        matcher("app", MatchOp::Equal, "a"),
    ];
    assert_eq!(
        log_query("web", Some(&own), &repeated, &[], &[]).as_deref(),
        Ok(r#"{namespace="web",cluster="eu-1",app="a"}"#)
    );
    for (label, op, value) in [
        ("namespace", MatchOp::Equal, "other"),
        ("namespace", MatchOp::NotEqual, "web"),
        ("namespace", MatchOp::Regex, "web"),
        ("namespace", MatchOp::Regex, "web|other"),
        ("namespace", MatchOp::NotRegex, "x"),
        ("cluster", MatchOp::Equal, "us-1"),
        ("cluster", MatchOp::NotEqual, "eu-1"),
        ("cluster", MatchOp::Regex, "eu-1"),
    ] {
        let matchers = [matcher(label, op, value)];
        let refused = log_query("web", Some(&own), &matchers, &[], &[]).unwrap_err();
        assert!(refused.contains(&format!("`{label}`")), "{refused}");
        assert!(refused.contains("drop that matcher"), "{refused}");
        assert!(!refused.contains("eu-1"), "{refused}");
    }
}

/// A Kubernetes label key is not a label of either backend; the refusal gives
/// the name such a key is stored under, and repeats no other text.
#[test]
fn a_kubernetes_label_key_is_answered_with_the_stored_name() {
    let refusal = |label: &str| {
        let matchers = [matcher(label, MatchOp::Equal, "x")];
        log_query("web", None, &matchers, &[], &[]).unwrap_err()
    };
    let key = refusal("app.kubernetes.io/name");
    assert!(key.contains("`app_kubernetes_io_name`"), "{key}");
    for odd in ["a\"b", "1a", "", &"a.".repeat(400)] {
        assert!(!refusal(odd).contains("may be"), "{odd:?}");
    }
}

/// Each refused part is answered with its name and a right one.
#[test]
fn a_refused_part_names_itself_and_an_example() {
    let by = ["pod".to_string()];
    let many = vec!["a".to_string(); MATCHERS_MAX + 1];
    let matchers = vec![matcher("app", MatchOp::Equal, "a"); MATCHERS_MAX + 1];
    let refusal = |parts: MetricParts<'_>| metric_query("web", parts).unwrap_err();
    for (refused, named, example) in [
        (
            refusal(parts("up{a=\"b\"}")),
            "`metric`",
            "container_memory",
        ),
        (
            refusal(MetricParts {
                by: &by,
                ..parts("up")
            }),
            "`by`",
            r#""aggregate": "sum""#,
        ),
        (
            refusal(MetricParts {
                by: &many,
                ..parts("up")
            }),
            "`by`",
            r#"["pod"]"#,
        ),
        (
            refusal(MetricParts {
                matchers: &matchers,
                ..parts("up")
            }),
            "`matchers`",
            "web|api",
        ),
    ] {
        assert!(
            refused.contains(named) && refused.contains(example),
            "{refused}"
        );
    }
}

/// What Go's `strconv.Unquote`, with which both backends read a string, makes
/// of `quoted`.
fn unquoted(quoted: &str) -> String {
    let inner = quoted.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
    let mut chars = inner.chars();
    let mut text = String::new();
    while let Some(c) = chars.next() {
        assert!(c != '"' && c != '\n', "ends or breaks the string: {quoted}");
        text.push(match c {
            '\\' => match chars.next().unwrap() {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                same @ ('\\' | '"') => same,
                other => panic!("\\{other} in {quoted}"),
            },
            c => c,
        });
    }
    text
}

proptest::proptest! {
    /// Whatever text the caller sends, it stays inside its string: outside
    /// the strings there is one selector, and it opens with the namespace.
    #[test]
    fn no_text_escapes_its_string(values in proptest::collection::vec(".{0,24}", 1..5)) {
        let matchers: Vec<Matcher> =
            values.iter().map(|v| matcher("app", MatchOp::Equal, v)).collect();
        let query = log_query("web", None, &matchers, &values, &values).unwrap();
        let confined = query.starts_with(r#"{namespace="web","#);
        proptest::prop_assert!(confined);
        let shape = outside_strings(&query);
        proptest::prop_assert_eq!(shape.matches('{').count(), 1);
        proptest::prop_assert_eq!(shape.matches('}').count(), 1);
        proptest::prop_assert!(!shape.contains(" or "));
    }

    /// The same of a metric query, whose texts sit inside a function and an
    /// aggregate; the values are the texts sent, byte for byte.
    #[test]
    fn no_text_escapes_a_metric_query(
        values in proptest::collection::vec("[\\PC\n\t\r\"\\\\{}\\[\\]()|=~#`']{0,24}", 1..5),
    ) {
        let by = ["pod".to_string()];
        let ops = [MatchOp::Equal, MatchOp::NotEqual, MatchOp::Regex, MatchOp::NotRegex];
        let matchers: Vec<Matcher> =
            values.iter().zip(ops).map(|(v, op)| matcher("app", op, v)).collect();
        let query = metric_query("web", MetricParts {
            matchers: &matchers,
            function: Some(RangeFunction::Rate),
            aggregate: Some(Aggregate::Sum),
            by: &by,
            ..parts("up")
        })
        .unwrap();
        let ops: String = matchers.iter().map(|m| format!(",app{}", m.op.as_str())).collect();
        let shape = format!("sum by (pod) (rate(up{{namespace=,exported_namespace=~{ops}}}[300s]))");
        proptest::prop_assert_eq!(outside_strings(&query), shape);
        for value in &values {
            proptest::prop_assert_eq!(&unquoted(&quoted(value)), value);
        }
    }
}
