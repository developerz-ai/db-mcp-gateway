//! A Secret answers its key names, never a value, whichever way it comes
//! back: read as itself, inside a list, quoted whole in the annotation
//! `kubectl apply` leaves, embedded in another object, or as manifest text in
//! a string.
//!
//! Everything the API returns passes [`scrub`] before any of it is shown. It
//! is a rule about Secret objects: a password somebody wrote into a ConfigMap
//! or a pod's `env` is not one, and is shown.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

/// Annotations holding a whole earlier copy of the object.
const APPLIED_COPIES: [&str; 3] = [
    "kubectl.kubernetes.io/last-applied-configuration",
    "objectset.rio.cattle.io/applied",
    "kapp.k14s.io/original",
];

/// `kind: Secret` in YAML or JSON text, however deeply the quotes are escaped.
/// `\b` keeps `SecretStore` out.
static SECRET_TEXT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\bkind[\\"']*\s*:\s*[\\"']*Secret(?:List)?\b"#).ok());

const TEXT_WITHHELD: &str = "[withheld: this text embeds a Secret manifest]";

/// What may be shown of `value`, an object (or list) of `kind` as discovery
/// named it. List items carry no `kind` of their own, so the caller's is used.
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
        Value::String(text) if embeds_secret(&text) => TEXT_WITHHELD.into(),
        other => other,
    }
}

fn scrub_object(context: Option<&str>, mut map: Map<String, Value>) -> Value {
    let own = map.get("kind").and_then(Value::as_str).map(str::to_owned);
    // The object's own `kind` never talks the gateway out of what discovery
    // said it read.
    let is = |kind: &str| own.as_deref() == Some(kind) || context == Some(kind);
    if let Some(item_kind) = list_item_kind(context, own.as_deref(), &map) {
        if let Some(Value::Array(items)) = map.remove("items") {
            let items = items.into_iter().map(|item| scrub(&item_kind, item));
            map.insert("items".into(), items.collect());
        }
        // A list has nothing else to say; a field beside its items is not
        // one the rules above looked at.
        map.retain(|key, _| ["apiVersion", "kind", "metadata", "items"].contains(&key.as_str()));
        return Value::Object(map);
    }
    let has_body = ["metadata", "data", "stringData"]
        .iter()
        .any(|key| map.contains_key(*key));
    // A bare `{kind: Secret, name: x}` is a reference, not a Secret.
    if context == Some("Secret") || (is("Secret") && has_body) {
        return secret_view(&map);
    }
    if is("ConfigMap") && holds_release(&map) {
        withhold_data(&mut map);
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

/// The kind of each of a list's items; `None` when this is not a list.
fn list_item_kind(
    context: Option<&str>,
    own: Option<&str>,
    map: &Map<String, Value>,
) -> Option<String> {
    map.get("items")?.as_array()?;
    let own = own?.strip_suffix("List")?;
    Some(match context {
        // Asked for by resource: discovery's word outranks the body's.
        Some(kind) => kind.to_owned(),
        None => own.to_owned(),
    })
}

/// Names only: no value, and nothing that could be a copy of one. Labels and
/// annotations are free text, so only their keys are given.
fn secret_view(map: &Map<String, Value>) -> Value {
    let metadata = map.get("metadata").unwrap_or(&Value::Null);
    let keys = |value: Option<&Value>| -> Vec<String> {
        let map = value.and_then(Value::as_object);
        map.map(|m| m.keys().cloned().collect()).unwrap_or_default()
    };
    let mut data_keys = keys(map.get("data"));
    data_keys.extend(keys(map.get("stringData")));
    data_keys.sort_unstable();
    data_keys.dedup();
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": metadata["name"],
            "namespace": metadata["namespace"],
            "creationTimestamp": metadata["creationTimestamp"],
            "label_keys": keys(metadata.get("labels")),
            "annotation_keys": keys(metadata.get("annotations")),
        },
        "type": map.get("type"),
        "immutable": map.get("immutable"),
        "data_keys": data_keys,
    })
}

/// Helm can keep a release, rendered Secrets included, in a ConfigMap as
/// compressed text no pattern can read.
fn holds_release(map: &Map<String, Value>) -> bool {
    map.get("metadata")
        .is_some_and(|m| m["labels"]["owner"] == "helm")
}

fn withhold_data(map: &mut Map<String, Value>) {
    for field in ["data", "binaryData"] {
        if let Some(Value::Object(data)) = map.get_mut(field) {
            for value in data.values_mut() {
                *value = "[withheld: a packed release can hold Secrets]".into();
            }
        }
    }
}

fn embeds_secret(text: &str) -> bool {
    // A pattern that does not compile must withhold, not let through.
    SECRET_TEXT.as_ref().is_none_or(|re| re.is_match(text))
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
