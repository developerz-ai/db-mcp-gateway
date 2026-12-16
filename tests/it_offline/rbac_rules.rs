//! The RBAC the docs give an operator is the RBAC the cluster suite runs with,
//! and names every resource: a wildcard also matches subresources that run
//! commands or open tunnels, whatever the verb says.

use serde_json::Value;

const DOC: &str = include_str!("../../website/docs/deployment/kubernetes.md");
const FIXTURES: &str = include_str!("../it_k8s/fixtures.yaml");
/// The subresources some tool needs.
const SUBRESOURCES: [&str; 5] = [
    "pods/log",
    "pods/exec",
    "deployments/scale",
    "statefulsets/scale",
    "serviceaccounts/token",
];

/// The `dbmcp-gateway-*` ClusterRoles in `text`, by name.
fn roles(text: &str) -> Vec<(String, Value)> {
    text.split("\n---\n")
        .filter(|doc| doc.contains("kind: ClusterRole\n"))
        .map(|doc| serde_saphyr::from_str::<Value>(doc).expect("a ClusterRole parses"))
        .map(|doc| {
            (
                doc["metadata"]["name"].as_str().unwrap().to_owned(),
                doc["rules"].clone(),
            )
        })
        .filter(|(name, _)| name.starts_with("dbmcp-gateway-"))
        .collect()
}

fn documented() -> Vec<(String, Value)> {
    let start = DOC.find("## Cluster access").expect("the RBAC section");
    let yaml = DOC[start..]
        .split("```yaml\n")
        .nth(1)
        .expect("a yaml block");
    let yaml = yaml.split("\n```").next().unwrap();
    roles(&yaml.replace("[deployer]", "[reader]"))
}

#[test]
fn every_rule_names_its_resources() {
    let documented = documented();
    assert_eq!(documented.len(), 3);
    for (name, rules) in documented.iter().chain(&roles(FIXTURES)) {
        for rule in rules.as_array().unwrap() {
            assert!(!rule.to_string().contains('*'), "{name}: {rule}");
            for resource in rule["resources"].as_array().unwrap() {
                let resource = resource.as_str().unwrap();
                let known = !resource.contains('/') || SUBRESOURCES.contains(&resource);
                assert!(known, "{name}: {resource}");
            }
        }
    }
}

#[test]
fn the_documented_roles_are_the_tested_ones() {
    assert_eq!(documented(), roles(FIXTURES));
}
