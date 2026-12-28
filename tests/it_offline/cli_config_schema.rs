//! website/static/config.schema.json against the serde types. The schema is
//! hand-written, so `tests/data/check/full.yaml` — every config key, once —
//! ties the two: it parses (every section denies unknown keys, so each key
//! exists in the serde types), and its key paths are exactly the schema's.

use std::collections::BTreeSet;

use db_mcp_gateway::config::ConfigFile;
use regex::Regex;
use serde_json::{Value, json};

use crate::json_schema::accepts;

const FULL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/check/full.yaml");
const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/website/static/config.schema.json"
);

/// Maps keyed by operator-chosen names; the schema types their values with
/// `additionalProperties`, written `.*` here.
const NAME_MAPS: &[&str] = &[".constraint_profiles"];

fn yaml_paths(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let key = if NAME_MAPS.contains(&prefix) {
                    "*"
                } else {
                    key.as_str()
                };
                let path = format!("{prefix}.{key}");
                out.insert(path.clone());
                yaml_paths(child, &path, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                yaml_paths(item, &format!("{prefix}[]"), out);
            }
        }
        _ => {}
    }
}

fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    match node["$ref"].as_str() {
        Some(reference) => {
            let name = reference.strip_prefix("#/$defs/").expect("local $ref");
            &root["$defs"][name]
        }
        None => node,
    }
}

fn schema_paths(root: &Value, node: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    let node = resolve(root, node);
    if let Some(branches) = node["oneOf"].as_array() {
        for branch in branches {
            schema_paths(root, branch, prefix, out);
        }
    }
    if let Some(values @ Value::Object(_)) = node.get("additionalProperties") {
        out.insert(format!("{prefix}.*"));
        schema_paths(root, values, &format!("{prefix}.*"), out);
    }
    if let Some(items) = node.get("items") {
        schema_paths(root, items, &format!("{prefix}[]"), out);
    }
    if let Some(Value::Object(properties)) = node.get("properties") {
        assert_eq!(
            node["additionalProperties"],
            Value::Bool(false),
            "{prefix}: every object rejects unknown keys, as the serde types do"
        );
        for (key, child) in properties {
            let path = format!("{prefix}.{key}");
            out.insert(path.clone());
            schema_paths(root, child, &path, out);
        }
    }
}

#[test]
fn full_fixture_parses_with_the_real_parser() {
    ConfigFile::from_file(std::path::Path::new(FULL)).expect("full.yaml is a valid config");
}

#[test]
fn schema_keys_match_the_serde_types() {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    let full: Value = serde_saphyr::from_str(&std::fs::read_to_string(FULL).unwrap()).unwrap();
    let mut from_schema = BTreeSet::new();
    schema_paths(&schema, &schema, "", &mut from_schema);
    let mut from_yaml = BTreeSet::new();
    yaml_paths(&full, "", &mut from_yaml);
    let only_schema: Vec<_> = from_schema.difference(&from_yaml).collect();
    let only_yaml: Vec<_> = from_yaml.difference(&from_schema).collect();
    assert!(
        only_schema.is_empty() && only_yaml.is_empty(),
        "schema-only keys (absent from full.yaml): {only_schema:?}\n\
         full.yaml-only keys (absent from the schema): {only_yaml:?}"
    );
}

/// A grant the editor calls valid boots, and one it marks does not.
#[test]
fn the_schema_and_the_parser_agree_on_what_a_grant_needs() {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    let full: Value = serde_saphyr::from_str(&std::fs::read_to_string(FULL).unwrap()).unwrap();
    for (grant, valid) in [
        (
            json!({ "server": "prod", "database": "*", "action": "query_read" }),
            true,
        ),
        (json!({ "server": "prod", "action": "query_read" }), false),
        (
            json!({ "server": "prod", "database": "*", "action": "query_read",
                    "scope": "cluster_wide" }),
            false,
        ),
        (
            json!({ "server": "cluster", "action": "cluster_read", "scope": "cluster_wide" }),
            true,
        ),
        (json!({ "server": "cluster", "action": "mint" }), false),
        (
            json!({ "server": "cluster", "database": "web", "action": "cluster_act",
                    "scope": "cluster_wide" }),
            false,
        ),
    ] {
        let mut config = full.clone();
        config["permissions"] = json!([{ "group": "g", "grants": [grant] }]);
        config.as_object_mut().unwrap().remove("service_accounts");
        let parsed = ConfigFile::from_yaml_str(&config.to_string());
        assert_eq!(parsed.is_ok(), valid, "parser, {grant}: {:?}", parsed.err());
        assert_eq!(
            accepts(&schema["$defs"]["grant"], &grant),
            valid,
            "schema, {grant}"
        );
    }
}

/// A tenant the editor calls valid boots, and one it marks does not.
#[test]
fn the_schema_and_the_parser_agree_on_what_a_tenant_is() {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    let full: Value = serde_saphyr::from_str(&std::fs::read_to_string(FULL).unwrap()).unwrap();
    let rule = &schema["$defs"]["backend_tenant"];
    let pattern = Regex::new(rule["pattern"].as_str().unwrap()).unwrap();
    let excluded = rule["not"]["enum"].as_array().unwrap();
    let (longest, too_long) = ("a".repeat(150), "a".repeat(151));
    for (tenant, valid) in [
        ("prod-eu.1", true),
        ("A!-_.*'()z", true),
        ("...", true),
        (longest.as_str(), true),
        (too_long.as_str(), false),
        ("", false),
        (".", false),
        ("..", false),
        ("a|b", false),
        ("a:b", false),
        ("a/b", false),
        ("a b", false),
        ("é", false),
    ] {
        let in_schema = pattern.is_match(tenant) && !excluded.contains(&json!(tenant));
        assert_eq!(in_schema, valid, "schema, {tenant:?}");
        for key in ["loki_tenant", "prometheus_tenant"] {
            let mut config = full.clone();
            let cluster = config["servers"].as_array_mut().unwrap().iter_mut();
            let mut cluster = cluster.filter(|server| server["kind"] == "kubernetes");
            cluster.next().unwrap()["kubernetes"][key] = json!(tenant);
            let parsed = ConfigFile::from_yaml_str(&config.to_string());
            assert_eq!(parsed.is_ok(), valid, "{key}: {tenant:?}: {parsed:?}");
        }
    }
}

/// A key that means nothing without a backend's URL: the editor marks it where
/// boot refuses it, and with the URL both take it.
#[test]
fn the_schema_and_the_parser_agree_on_what_needs_a_url() {
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    let full: Value = serde_saphyr::from_str(&std::fs::read_to_string(FULL).unwrap()).unwrap();
    let needs = &schema["$defs"]["kubernetes"]["dependentRequired"];
    let selector = json!({ "label": "cluster", "value": "a" });
    for backend in ["loki", "prometheus"] {
        let url = format!("{backend}_url");
        for (what, value) in [("tenant", json!("prod")), ("selector", selector.clone())] {
            let key = format!("{backend}_{what}");
            assert_eq!(needs[&key], json!([url]), "schema, {key}");
            for has_url in [false, true] {
                let mut config = full.clone();
                let servers = config["servers"].as_array_mut().unwrap();
                servers.retain(|server| server["kind"] == "kubernetes");
                servers.truncate(1);
                let target = servers[0]["kubernetes"].as_object_mut().unwrap();
                target.retain(|key, _| !key.starts_with("loki") && !key.starts_with("prometheus"));
                target.insert(key.clone(), value.clone());
                if has_url {
                    target.insert(url.clone(), json!("https://backend.example"));
                }
                for unrelated in ["permissions", "service_accounts"] {
                    config.as_object_mut().unwrap().remove(unrelated);
                }
                let parsed = ConfigFile::from_yaml_str(&config.to_string());
                assert_eq!(parsed.is_ok(), has_url, "parser, {key}: {:?}", parsed.err());
            }
        }
    }
}
