//! What may be shown of an object. Everything the API returns passes [`scrub`]
//! before any of it is.
//!
//! An allowlist, not a filter: each kind shows the fields its [`shape`] names
//! and nothing else, so a field nobody listed is absent rather than trusted.
//! The one free text shown is what a Kubernetes component wrote about an event,
//! masked. A Secret and a ConfigMap answer their key names, never a value.

use serde_json::{Map, Value};

use super::shape::{self, Shape};
use crate::scrub::shared as masker;

/// What may be shown of `value`, one object of `kind`: the kind that was asked
/// for, not the one the object claims. A kind without a shape shows its kind
/// alone.
pub fn scrub(kind: &str, value: Value) -> Value {
    let mut shown = Map::new();
    shown.insert("kind".into(), kind.into());
    if let (Some((metadata, fields)), Value::Object(map)) = (shape::of(kind), &value) {
        project_into(&mut shown, &[("metadata", metadata)], map);
        project_into(&mut shown, fields, map);
    }
    Value::Object(shown)
}

/// The `fields` of `map` into `out`, each cut down to its shape.
fn project_into(out: &mut Map<String, Value>, fields: &[(&str, Shape)], map: &Map<String, Value>) {
    for (name, shape) in fields {
        let Some(value) = map.get(*name) else {
            continue;
        };
        if let Shape::Keys(to) = shape {
            if let Some(keys) = keys(value) {
                out.insert((*to).into(), keys);
            }
        } else if let Some(shown) = project(shape, value) {
            out.insert((*name).into(), shown);
        }
    }
}

/// `value` cut down to `shape`; `None` where it is not of that shape.
fn project(shape: &Shape, value: &Value) -> Option<Value> {
    match (shape, value) {
        (Shape::Value, Value::Bool(_) | Value::Number(_) | Value::String(_)) => Some(value.clone()),
        (Shape::Masked(max), Value::String(text)) => masked(text, *max),
        (Shape::Present, Value::Object(_)) => Some(Value::Object(Map::new())),
        (Shape::Keys(_), _) => keys(value),
        (Shape::Fields(fields), Value::Object(map)) => {
            let mut out = Map::new();
            project_into(&mut out, fields, map);
            Some(Value::Object(out))
        }
        (Shape::Each(item), Value::Array(items)) => {
            Some(items.iter().filter_map(|v| project(item, v)).collect())
        }
        (Shape::Values(item), Value::Object(map)) => Some(Value::Object(
            map.iter()
                .filter_map(|(k, v)| Some((k.clone(), project(item, v)?)))
                .collect(),
        )),
        _ => None,
    }
}

/// `text` with every credential the gateway's masker knows replaced, then cut
/// to `max` bytes. Masked before it is cut, so no cut hides a credential from
/// the patterns. Without a masker, nothing.
fn masked(text: &str, max: usize) -> Option<Value> {
    let mut text = masker().ok()?.scrub_str(text);
    if text.len() > max {
        text.truncate(text.floor_char_boundary(max));
        text.push('…');
    }
    Some(text.into())
}

fn keys(value: &Value) -> Option<Value> {
    let mut keys: Vec<&String> = value.as_object()?.keys().collect();
    keys.sort_unstable();
    Some(keys.into_iter().map(|k| Value::String(k.clone())).collect())
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
