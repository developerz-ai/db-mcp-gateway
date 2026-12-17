//! What may be shown of an object. Everything the API returns passes [`scrub`]
//! before any of it is.
//!
//! A Secret and a ConfigMap answer their key names, never a value. Of the
//! other kinds served, free text is withheld by where the API puts it
//! (annotations, the value of a name-value pair, a command and its arguments)
//! and every other string by its shape: one that could be a document may be a
//! Secret's manifest, in any spelling, so nobody looks inside. A log line and
//! a label are shown.

use serde_json::{Map, Value, json};

const WITHHELD: &str = "[withheld]";

/// What may be shown of `value`, one object of `kind`: the kind that was asked
/// for, not the one the object claims.
pub fn scrub(kind: &str, value: Value) -> Value {
    match value {
        Value::Object(map) if matches!(kind, "Secret" | "ConfigMap") => names_view(kind, &map),
        other => withhold(other),
    }
}

fn withhold(value: Value) -> Value {
    match value {
        Value::Object(mut map) => {
            map.remove("managedFields");
            // `env`, the headers of a probe.
            let pair = map.contains_key("name") && map.contains_key("value");
            let shown = map.into_iter().map(|(key, value)| {
                let free = matches!(key.as_str(), "annotations" | "command" | "args");
                let free = free || (pair && key == "value");
                let value = if free { blank(value) } else { withhold(value) };
                (key, value)
            });
            Value::Object(shown.collect())
        }
        Value::Array(items) => items.into_iter().map(withhold).collect(),
        Value::String(text) if is_document(&text) => WITHHELD.into(),
        other => other,
    }
}

/// `value` with every string in it withheld; the keys stay.
fn blank(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map.into_iter().map(|(k, v)| (k, blank(v))).collect()),
        Value::Array(items) => items.into_iter().map(blank).collect(),
        Value::String(_) => WITHHELD.into(),
        other => other,
    }
}

/// Whether `text` could hold an object: several lines (as YAML breaks them),
/// or the start of a JSON or a YAML flow value.
fn is_document(text: &str) -> bool {
    text.contains(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'])
        || text.trim_start().starts_with(['{', '['])
}

/// Names only: no value, and nothing that could be a copy of one. Labels and
/// annotations are free text, so only their keys are given.
fn names_view(kind: &str, map: &Map<String, Value>) -> Value {
    let metadata = map.get("metadata").unwrap_or(&Value::Null);
    let text = |value: &Value| value.as_str().map(|text| withhold(text.into()));
    let keys = |value: &Value| -> Vec<String> {
        let map = value.as_object();
        map.map(|m| m.keys().cloned().collect()).unwrap_or_default()
    };
    let mut data_keys: Vec<String> = ["data", "stringData", "binaryData"]
        .iter()
        .filter_map(|field| map.get(*field))
        .flat_map(keys)
        .collect();
    data_keys.sort_unstable();
    data_keys.dedup();
    json!({
        "kind": kind,
        "metadata": {
            "name": text(&metadata["name"]),
            "namespace": text(&metadata["namespace"]),
            "creationTimestamp": text(&metadata["creationTimestamp"]),
            "label_keys": keys(&metadata["labels"]),
            "annotation_keys": keys(&metadata["annotations"]),
        },
        "type": map.get("type").and_then(text),
        "immutable": map.get("immutable").and_then(Value::as_bool),
        "data_keys": data_keys,
    })
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
