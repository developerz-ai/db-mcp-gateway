//! `config/example.yaml` is what an operator copies: it parses, its commented
//! examples parse where they stand, and no key the parser takes is missing.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;
use serde_saphyr::Error;

use crate::config::yaml::raw::RawConfigFile;
use crate::config::yaml::{AdminConfig, ConfigFile, non_leaking_options};

const EXAMPLE: &str = include_str!("../../../../config/example.yaml");

/// How a commented example starts: a list item or a mapping key. It ends
/// with its comment.
const STARTS: [&str; 9] = [
    "- name: ",
    "- group: ",
    "- user: ",
    "- kind: ",
    "admin:",
    "constraint_profiles:",
    "permissions_store:",
    "service_accounts:",
    "result_digest:",
];

/// The example with every commented example uncommented in place, and the
/// files boot would read pointed at one that exists.
fn uncommented() -> (usize, String) {
    let (mut inside, mut examples, mut yaml) = (false, 0, String::new());
    for line in EXAMPLE.lines() {
        let (indent, text) = line.split_at(line.len() - line.trim_start().len());
        let code = text.strip_prefix("# ");
        if !inside && code.is_some_and(|c| STARTS.iter().any(|start| c.starts_with(start))) {
            (inside, examples) = (true, examples + 1);
        }
        inside &= code.is_some();
        match code {
            Some(code) if inside => yaml.push_str(&format!("{indent}{code}\n")),
            _ => yaml.push_str(&format!("{line}\n")),
        }
    }
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    for path in ["/run/secrets/cluster/ca.crt", "/run/secrets/mongo/ca.crt"] {
        assert!(yaml.contains(path), "the example names {path}");
        yaml = yaml.replace(path, ca);
    }
    (examples, yaml)
}

/// Parsing the committed example file catches breaking schema drift
/// before it ships — every key in it must be modeled, since the top level
/// denies unknown keys.
#[test]
fn it_parses_as_committed() {
    let config = ConfigFile::from_yaml_str(EXAMPLE).expect("example.yaml stays parseable");
    assert!(config.logging.result_digest.is_none());
    assert!(config.servers.iter().any(|s| s.name == "prod"));
    assert!(config.servers.iter().any(|s| s.name == "staging"));
    assert!(
        config
            .permissions
            .iter()
            .any(|p| p.group() == Some("backend-engineers"))
    );
}

/// An operator uncomments an example where it stands, so all of them together
/// must still be one valid config.
#[test]
fn it_parses_with_every_example_uncommented() {
    let (examples, yaml) = uncommented();
    assert_eq!(examples, 13, "an example is gone, or starts in a new way");
    let config = ConfigFile::from_yaml_str(&yaml).expect("the examples parse together");
    assert!(config.servers.iter().any(|s| s.kubernetes.is_some()));
    assert!(matches!(config.admin, AdminConfig::Enabled { .. }));
    assert_eq!(
        config.logging.result_digest.unwrap().references().count(),
        2
    );
}

/// The parser itself says which keys a mapping takes, when it is handed one it
/// does not: a key added to the schema and not to the example fails here.
#[test]
fn it_shows_every_key_the_parser_takes() {
    let example: Value =
        serde_saphyr::from_str_with_options(&uncommented().1, non_leaking_options())
            .expect("the examples are YAML");
    let mut mappings = Vec::new();
    collect_mappings(&example, String::new(), &mut mappings);

    let mut shown: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut taken: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for pointer in mappings {
        let mut probed = example.clone();
        let mapping = probed.pointer_mut(&pointer).and_then(Value::as_object_mut);
        let mapping = mapping.expect("a mapping of the example");
        // `/servers/2/databases/0` and its siblings are one place.
        let place = pointer.split('/').map(|key| match key.parse::<usize>() {
            Ok(_) => "[]",
            Err(_) => key,
        });
        let place = place.collect::<Vec<_>>().join("/");
        let keys = shown.entry(place.clone()).or_default();
        keys.extend(mapping.keys().cloned());
        mapping.insert("no_such_key".into(), Value::Null);
        let refused: Result<RawConfigFile, Error> =
            serde_saphyr::from_str_with_options(&probed.to_string(), non_leaking_options());
        // Not refused as a key: a map of names the operator picks, or the
        // one-key form of an enum.
        if let Err(Error::SerdeUnknownField { expected, .. }) = &refused {
            taken.entry(place).or_default().extend(expected);
        }
    }

    for place in [
        "",
        "/servers/[]",
        "/permissions/[]/grants/[]",
        "/logging/result_digest",
        "/logging/stream/[]",
    ] {
        assert!(taken.contains_key(place), "nothing learnt at {place:?}");
    }
    let missing: Vec<String> = taken
        .iter()
        .flat_map(|(place, keys)| {
            let shown = &shown[place];
            keys.iter()
                .filter(|key| !shown.contains(**key))
                .map(move |key| format!("{place}/{key}"))
        })
        .collect();
    assert!(missing.is_empty(), "config/example.yaml lacks {missing:#?}");
}

fn collect_mappings(value: &Value, at: String, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                collect_mappings(child, format!("{at}/{key}"), out);
            }
            out.push(at);
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_mappings(item, format!("{at}/{index}"), out);
            }
        }
        _ => {}
    }
}
