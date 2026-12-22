//! No admin body drops a key it does not know, at any depth: values made from
//! the document's own schemas, each with one key too many somewhere in it.

use super::*;

/// Values of `schema`, among them each of its alternatives, with every
/// property it has.
fn samples(schema: &Value) -> Vec<Value> {
    if let Some(reference) = schema["$ref"].as_str() {
        return samples(&super::schema(last_segment(reference)));
    }
    if let Some(alternatives) = schema["oneOf"].as_array() {
        return alternatives.iter().flat_map(samples).collect();
    }
    if let Some(values) = schema["enum"].as_array() {
        return values.clone();
    }
    if let Some(value) = schema.get("const") {
        return vec![value.clone()];
    }
    let kind = schema["type"].as_str().or(schema["type"][0].as_str());
    let sample = match (kind, schema["format"].as_str()) {
        (Some("object"), _) => return objects(schema),
        (Some("array"), _) => samples(&schema["items"]).into(),
        (Some("string"), Some("uuid")) => json!(Uuid::nil()),
        (Some("string"), Some("date-time")) => json!(Utc::now()),
        (Some("string"), None) => json!("x"),
        (Some("integer"), _) => json!(1),
        (Some("boolean"), _) => json!(true),
        _ => panic!("no sample for {schema}"),
    };
    vec![sample]
}

/// As many as the property with the most alternatives has. A client that checks
/// its body against the document is told of an unknown key there as well.
fn objects(schema: &Value) -> Vec<Value> {
    assert_eq!(schema["additionalProperties"], false, "open: {schema}");
    let properties = schema["properties"].as_object().into_iter().flatten();
    let properties: Vec<(&String, Vec<Value>)> = properties
        .map(|(name, schema)| (name, samples(schema)))
        .collect();
    if schema["maxProperties"] == 1 {
        let alone = |(name, samples): &(&String, Vec<Value>)| json!({ *name: samples[0] });
        return properties.iter().map(alone).collect();
    }
    let most = properties.iter().map(|(_, samples)| samples.len()).max();
    let one = |nth: usize| {
        let property = |(name, samples): &(&String, Vec<Value>)| {
            (
                name.to_string(),
                samples[nth.min(samples.len() - 1)].clone(),
            )
        };
        properties.iter().map(property).collect()
    };
    (0..most.unwrap_or(1)).map(one).collect()
}

/// `body` once for every object in it, itself included, which then has an
/// unknown key.
fn with_an_unknown_key(body: &Value) -> Vec<Value> {
    let mut bodies = Vec::new();
    if body.is_object() {
        let mut changed = body.clone();
        changed["no-such-field"] = json!(0);
        bodies.push(changed);
    }
    let pointers: Vec<String> = match body {
        Value::Object(fields) => fields.keys().map(|name| format!("/{name}")).collect(),
        Value::Array(items) => (0..items.len()).map(|nth| format!("/{nth}")).collect(),
        _ => Vec::new(),
    };
    for pointer in pointers {
        for inner in with_an_unknown_key(body.pointer(&pointer).expect("a part of it")) {
            let mut changed = body.clone();
            *changed.pointer_mut(&pointer).expect("a part of it") = inner;
            bodies.push(changed);
        }
    }
    bodies
}

fn is_closed<T: DeserializeOwned>(name: &str) {
    let mut schema = schema(name);
    // The one part that is read past, whatever is in it.
    let properties = schema["properties"].as_object_mut();
    properties.expect("a body of fields").remove("unusable");
    for body in samples(&schema) {
        if let Err(refused) = serde_json::from_value::<T>(body.clone()) {
            panic!("{name}: {refused}: {body}");
        }
        for body in with_an_unknown_key(&body) {
            let read = serde_json::from_value::<T>(body.clone());
            assert!(read.is_err(), "{name} takes {body}");
        }
    }
}

fn last_segment(reference: &str) -> &str {
    reference.rsplit('/').next().expect("a name")
}

#[test]
fn no_body_drops_a_key_it_does_not_know() {
    let document = document();
    let paths = document["paths"].as_object().expect("paths").values();
    let operations = paths.flat_map(|path| path.as_object().expect("operations").values());
    let bodies = operations.filter_map(|operation| {
        operation["requestBody"]["content"]["application/json"]["schema"]["$ref"].as_str()
    });
    let mut checked = 0;
    for name in bodies.map(last_segment) {
        match name {
            "CreateUser" => is_closed::<CreateUserRequest>(name),
            "UpdateUser" => is_closed::<UpdateUserRequest>(name),
            "CreateDatabase" => is_closed::<CreateDatabaseRequest>(name),
            "UpdateDatabase" => is_closed::<UpdateDatabaseRequest>(name),
            "CreateGrant" => is_closed::<CreateGrantRequest>(name),
            "UpdateGrant" => is_closed::<UpdateGrantRequest>(name),
            "BatchRequest" => is_closed::<BatchRequest>(name),
            "ExplainRequest" => is_closed::<ExplainRequest>(name),
            "PermissionsDocument" => is_closed::<DiffRequest>(name),
            _ => panic!("say here which type reads {name}"),
        }
        checked += 1;
    }
    assert_eq!(checked, 9);
}
