//! The JSON Schema keywords that tie one key to another, as far as the
//! schemas this repo publishes use them. Types are not looked at, nor bounds
//! but `minItems`.

use serde_json::Value;

pub fn accepts(schema: &Value, value: &Value) -> bool {
    if let Some(verdict) = schema.as_bool() {
        return verdict;
    }
    let mut required = schema["required"].as_array().into_iter().flatten();
    let mut properties = schema["properties"].as_object().into_iter().flatten();
    let branch = |condition: &Value| {
        let branch = if accepts(condition, value) {
            "then"
        } else {
            "else"
        };
        accepts(&schema[branch], value)
    };
    required.all(|key| value.get(key.as_str().unwrap()).is_some())
        && properties.all(|(key, rule)| value.get(key).is_none_or(|v| accepts(rule, v)))
        && schema["enum"]
            .as_array()
            .is_none_or(|all| all.contains(value))
        && schema["minItems"]
            .as_u64()
            .is_none_or(|least| value.as_array().is_none_or(|all| all.len() as u64 >= least))
        && schema.get("if").is_none_or(branch)
}
