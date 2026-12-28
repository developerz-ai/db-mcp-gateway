//! Arguments several cluster tools take, in each form that leaves no doubt
//! what is meant, beside the one `tools/list` gives. What is not understood
//! is refused with the argument, the form and an example.

use serde::de::{Deserializer, Error as _};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::Value;

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::exec::k8s::selector::{MatchOp, Matcher};

/// `namespace`. `*` says what leaving it out says, the whole cluster, and is
/// judged as that.
pub(super) fn namespace<'de, D: Deserializer<'de>>(from: D) -> Result<Option<String>, D::Error> {
    let namespace: Option<String> = Option::deserialize(from)?;
    Ok(namespace.filter(|name| name != CLUSTER_WIDE_TARGET))
}

/// The namespace that `matchers` name in place of the argument: every one on
/// that label is `=`, with one and the same value. The call is then about that
/// namespace from the start, for the grant, the audit row and the query alike;
/// the matcher stays, and is one that repeats the argument. `*` is taken as it
/// is written, a name nothing has, and not as the argument's "every namespace".
pub(super) fn matched_namespace(matchers: &[Matcher]) -> Option<String> {
    let mut named = matchers.iter().filter(|m| m.label == "namespace");
    let first = named.next()?;
    let says_so = |m: &Matcher| matches!(m.op, MatchOp::Equal) && m.value == first.value;
    let one = says_so(first) && named.all(says_so) && first.value != CLUSTER_WIDE_TARGET;
    one.then(|| first.value.clone())
}

/// A `…_seconds` argument: `900`, `"900"`, or as both query languages write
/// it, `"15m"`.
pub(super) fn seconds<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u32>, D::Error> {
    parsed(
        from,
        |value| match value {
            Value::String(text) => duration_secs(&text),
            number => serde_json::from_value(number).ok(),
        },
        "a `*_seconds` argument takes seconds, e.g. 3600, or one duration, e.g. \"15m\", \"1h\"",
    )
}

/// `limit`, `tail_lines`: `100` or `"100"`.
pub(super) fn count<'de, D: Deserializer<'de>>(from: D) -> Result<Option<u32>, D::Error> {
    parsed(
        from,
        |value| match value {
            Value::String(text) => text.parse().ok(),
            number => serde_json::from_value(number).ok(),
        },
        "`limit` and `tail_lines` take a whole number, e.g. 100",
    )
}

/// [`texts`] to filter lines by. An empty one says nothing: it is in every
/// line, so an empty `excludes` would leave no line at all.
pub(super) fn filters<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<String>, D::Error> {
    let mut filters = texts(from)?;
    filters.retain(|text| !text.is_empty());
    Ok(filters)
}

/// A list of texts, or one.
pub(super) fn texts<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<String>, D::Error> {
    let texts: Option<Vec<String>> = parsed(
        from,
        |value| match value {
            Value::String(text) => Some(vec![text]),
            list => serde_json::from_value(list).ok(),
        },
        "`contains`, `excludes` and `by` each take a list of texts, e.g. [\"error\"]",
    )?;
    Ok(texts.unwrap_or_default())
}

pub(super) fn matchers<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<Matcher>, D::Error> {
    let matchers = parsed(
        from,
        read,
        "`matchers` takes a list, e.g. [{\"label\": \"app\", \"op\": \"=\", \"value\": \"web\"}]; \
         `op` is =, !=, =~ or !~",
    )?;
    Ok(matchers.unwrap_or_default())
}

fn read<T: DeserializeOwned>(value: Value) -> Option<T> {
    serde_json::from_value(value).ok()
}

/// What `read` makes of the value given; `None` for none and for `null`.
fn parsed<'de, D: Deserializer<'de>, T>(
    from: D,
    read: impl FnOnce(Value) -> Option<T>,
    form: &str,
) -> Result<Option<T>, D::Error> {
    match Value::deserialize(from)? {
        Value::Null => Ok(None),
        value => read(value).map(Some).ok_or_else(|| D::Error::custom(form)),
    }
}

/// `90`, `90s`, `15m`, `6h`, `7d` or `1w`, in seconds.
fn duration_secs(text: &str) -> Option<u32> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let unit = match &text[digits.len()..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 24 * 3600,
        "w" => 7 * 24 * 3600,
        _ => return None,
    };
    digits.parse::<u32>().ok()?.checked_mul(unit)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[derive(Debug, Deserialize)]
    struct Taken {
        #[serde(default, deserialize_with = "namespace")]
        namespace: Option<String>,
        #[serde(default, deserialize_with = "seconds")]
        since_seconds: Option<u32>,
        #[serde(default, deserialize_with = "count")]
        limit: Option<u32>,
        #[serde(default, deserialize_with = "filters")]
        contains: Vec<String>,
        #[serde(default, deserialize_with = "texts")]
        by: Vec<String>,
        #[serde(default, deserialize_with = "matchers")]
        matchers: Vec<Matcher>,
    }

    fn take(args: Value) -> Result<Taken, String> {
        serde_json::from_value(args).map_err(|err| err.to_string())
    }

    #[test]
    fn a_time_span_is_seconds_or_one_duration() {
        for (given, secs) in [
            (json!(90), Some(90)),
            (json!("90"), Some(90)),
            (json!("90s"), Some(90)),
            (json!("15m"), Some(900)),
            (json!("1h"), Some(3600)),
            (json!("7d"), Some(604_800)),
            (json!("0"), Some(0)),
            (Value::Null, None),
        ] {
            let taken = take(json!({ "since_seconds": given })).unwrap();
            assert_eq!(taken.since_seconds, secs, "{given}");
        }
        for bad in [
            json!("1h30m"),
            json!("now-1h"),
            json!("5ms"),
            json!("1H"),
            json!("h"),
            json!(""),
            json!("-5m"),
            json!(-5),
            json!(1.5),
            json!("99999999w"),
            json!("2026-01-01T00:00:00Z"),
            json!(["1h"]),
        ] {
            let refused = take(json!({ "since_seconds": bad })).unwrap_err();
            assert!(refused.contains("_seconds") && refused.contains("3600"));
        }
    }

    #[test]
    fn one_text_is_a_list_of_one_and_an_empty_filter_is_none() {
        for (given, texts) in [
            (json!("error"), vec!["error"]),
            (json!(["a", "", "b"]), vec!["a", "b"]),
            (json!(""), vec![]),
            (Value::Null, vec![]),
        ] {
            assert_eq!(take(json!({ "contains": given })).unwrap().contains, texts);
        }
        for bad in [json!(5), json!([5]), json!({ "text": "a" })] {
            let refused = take(json!({ "contains": bad })).unwrap_err();
            assert!(refused.contains("[\"error\"]"), "{refused}");
        }
        // No label has an empty name, and dropped it would leave one total.
        assert_eq!(take(json!({ "by": [""] })).unwrap().by, [""]);
    }

    #[test]
    fn matchers_name_a_namespace_only_where_they_leave_no_doubt() {
        let named = |matchers: &[(&str, &str, &str)]| {
            let matchers = matchers
                .iter()
                .map(|(label, op, value)| json!({ "label": label, "op": op, "value": value }));
            let given = json!({ "matchers": matchers.collect::<Vec<_>>() });
            matched_namespace(&take(given).unwrap().matchers)
        };
        let (web, app) = (("namespace", "=", "web"), ("app", "=", "a"));
        assert_eq!(named(&[app, web]).as_deref(), Some("web"));
        assert_eq!(named(&[web, web]).as_deref(), Some("web"));
        for doubtful in [
            vec![],
            vec![app],
            vec![web, ("namespace", "=", "api")],
            vec![web, ("namespace", "!=", "web")],
            vec![("namespace", "=~", "web")],
            vec![("namespace", "!=", "web")],
            vec![("namespace", "!~", "web")],
            // Not the argument's "every namespace".
            vec![("namespace", "=", "*")],
            vec![("exported_namespace", "=", "web")],
        ] {
            assert_eq!(named(&doubtful), None, "{doubtful:?}");
        }
    }

    #[test]
    fn a_star_is_no_namespace_and_a_number_may_be_text() {
        let taken = take(json!({ "namespace": "*", "limit": "7" })).unwrap();
        assert_eq!((taken.namespace, taken.limit), (None, Some(7)));
        let named = take(json!({ "namespace": "web" })).unwrap().namespace;
        assert_eq!(named.as_deref(), Some("web"));
        let refused = take(json!({ "limit": "all" })).unwrap_err();
        assert!(refused.contains("`limit`"), "{refused}");
    }

    #[test]
    fn matchers_of_another_shape_are_answered_with_the_right_one() {
        for bad in [
            json!({ "app": "web" }),
            json!("{app=\"web\"}"),
            json!(["app=web"]),
            json!([{ "label": "app", "op": "==", "value": "web" }]),
            json!([{ "name": "app", "value": "web" }]),
        ] {
            let refused = take(json!({ "matchers": bad })).unwrap_err();
            let example = r#"[{"label": "app", "op": "=", "value": "web"}]"#;
            assert!(refused.contains(example), "{refused}");
        }
        let given = json!([{ "label": "app", "value": "web" }]);
        assert_eq!(
            take(json!({ "matchers": given })).unwrap().matchers.len(),
            1
        );
        assert!(
            take(json!({ "matchers": null }))
                .unwrap()
                .matchers
                .is_empty()
        );
    }
}
