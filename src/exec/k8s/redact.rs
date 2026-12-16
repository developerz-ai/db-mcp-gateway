//! A Secret and a ConfigMap answer their key names, never a value, whichever
//! way they come back: read as themselves, inside a list, quoted whole in the
//! annotation `kubectl apply` leaves, embedded in another object, or as
//! manifest text in a string.
//!
//! Everything the API returns passes [`scrub`] before any of it is shown. A
//! password somebody wrote into a pod's `env` is in neither, and is shown.

use serde_json::{Map, Value, json};

/// Annotations holding a whole earlier copy of the object.
const APPLIED_COPIES: [&str; 3] = [
    "kubectl.kubernetes.io/last-applied-configuration",
    "objectset.rio.cattle.io/applied",
    "kapp.k14s.io/original",
];

/// The fields that hold values under key names.
const KEYED: [&str; 3] = ["data", "stringData", "binaryData"];

const TEXT_WITHHELD: &str = "[withheld: this text may embed a Secret manifest]";

/// What may be shown of `value`, one object of `kind` as discovery named it:
/// a list's items carry no `kind` of their own.
pub fn scrub(kind: &str, value: Value) -> Value {
    match value {
        Value::Object(map) => scrub_object(Some(kind), map),
        other => scrub_value(other),
    }
}

fn scrub_value(value: Value) -> Value {
    match value {
        Value::Object(map) => scrub_object(None, map),
        Value::Array(items) => items.into_iter().map(scrub_value).collect(),
        Value::String(text) if may_embed_secret(&text) => TEXT_WITHHELD.into(),
        other => other,
    }
}

fn scrub_object(context: Option<&str>, mut map: Map<String, Value>) -> Value {
    let own = map.get("kind").and_then(Value::as_str).map(str::to_owned);
    if holds_values(context, own.as_deref(), &map) {
        return names_view(context.or(own.as_deref()), &map);
    }
    let item_kind = own.as_deref().and_then(|own| own.strip_suffix("List"));
    if let (Some(item_kind), Some(Value::Array(items))) = (item_kind, map.get_mut("items")) {
        // Built anew: nothing beside the items of a list is needed, and a
        // field nobody looked at could hold anything.
        let items = std::mem::take(items).into_iter();
        let items: Value = items.map(|item| scrub(item_kind, item)).collect();
        return json!({ "kind": own, "items": items });
    }
    if let Some(Value::Object(metadata)) = map.get_mut("metadata") {
        metadata.remove("managedFields");
        if let Some(Value::Object(annotations)) = metadata.get_mut("annotations") {
            annotations.retain(|name, _| !APPLIED_COPIES.contains(&name.as_str()));
        }
    }
    let scrubbed = map
        .into_iter()
        .map(|(key, value)| (key, scrub_value(value)));
    Value::Object(scrubbed.collect())
}

/// Whether this is a Secret or a ConfigMap, or may be one. Neither the
/// object's own `kind` nor its absence talks the gateway out of it: values
/// beside `metadata` are how both look, and how a template of one does.
fn holds_values(context: Option<&str>, own: Option<&str>, map: &Map<String, Value>) -> bool {
    let is = |kind: Option<&str>| matches!(kind, Some("Secret" | "ConfigMap"));
    let has_metadata = map.contains_key("metadata");
    let has_values = KEYED.iter().any(|field| map.contains_key(*field));
    // A bare `{kind: Secret, name: x}` is a reference, not a Secret.
    is(context)
        || (is(own) && (has_metadata || has_values))
        || (has_metadata && has_values)
        || map.contains_key("stringData")
}

/// Names only: no value, and nothing that could be a copy of one. Labels and
/// annotations are free text, so only their keys are given.
fn names_view(kind: Option<&str>, map: &Map<String, Value>) -> Value {
    let metadata = map.get("metadata").unwrap_or(&Value::Null);
    let keys = |value: &Value| -> Vec<String> {
        let map = value.as_object();
        map.map(|m| m.keys().cloned().collect()).unwrap_or_default()
    };
    let mut data_keys: Vec<String> = KEYED
        .iter()
        .filter_map(|field| map.get(*field))
        .flat_map(keys)
        .collect();
    data_keys.sort_unstable();
    data_keys.dedup();
    json!({
        "kind": kind,
        "metadata": {
            "name": metadata["name"].as_str(),
            "namespace": metadata["namespace"].as_str(),
            "creationTimestamp": metadata["creationTimestamp"].as_str(),
            "label_keys": keys(&metadata["labels"]),
            "annotation_keys": keys(&metadata["annotations"]),
        },
        "type": map.get("type").and_then(Value::as_str),
        "immutable": map.get("immutable").and_then(Value::as_bool),
        "data_keys": data_keys,
    })
}

/// Whether `text` may hold a Secret's manifest, in whatever spelling YAML and
/// JSON allow and however deeply it is quoted: both words are enough.
fn may_embed_secret(text: &str) -> bool {
    text.contains("kind")
        && text.match_indices("Secret").any(|(at, word)| {
            let rest = &text[at + word.len()..];
            rest.starts_with("List") || !rest.starts_with(|c: char| c.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
