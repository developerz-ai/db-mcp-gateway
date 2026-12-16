//! Every road a Secret's value could take back to the caller. Each case holds
//! the value in plain and base64 form and searches the whole answer for both.

use base64::Engine;
use serde_json::{Value, json};

use super::*;

const VALUE: &str = "s3cr3t-canary-value";

fn encoded() -> String {
    base64::engine::general_purpose::STANDARD.encode(VALUE)
}

fn secret() -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": "db", "namespace": "web", "creationTimestamp": "2026-01-01T00:00:00Z",
            "labels": { "copy": VALUE },
            "annotations": {
                "kubectl.kubernetes.io/last-applied-configuration":
                    format!("{{\"kind\":\"Secret\",\"data\":{{\"password\":\"{}\"}}}}", encoded()),
                "example.com/copy": VALUE,
            },
            "managedFields": [{ "fieldsV1": { "f:data": { "f:password": {} }, "v:": VALUE } }],
        },
        "type": "Opaque",
        "data": { "password": encoded() },
        "stringData": { "extra": VALUE },
    })
}

#[track_caller]
fn assert_clean(answer: &Value) {
    let text = answer.to_string();
    assert!(!text.contains(VALUE), "plain value in {text}");
    assert!(!text.contains(&encoded()), "encoded value in {text}");
}

#[test]
fn a_secret_answers_its_key_names_only() {
    let view = scrub("Secret", secret());
    assert_clean(&view);
    assert_eq!(view["data_keys"], json!(["extra", "password"]));
    assert_eq!(view["metadata"]["name"], "db");
    assert_eq!(view["metadata"]["label_keys"], json!(["copy"]));
    assert!(view.get("data").is_none() && view["metadata"].get("managedFields").is_none());
}

/// The kind comes from discovery: an object that calls itself something else
/// is still the Secret that was read.
#[test]
fn a_secret_that_lies_about_its_kind_is_still_one() {
    for kind in [json!("ConfigMap"), json!("List"), Value::Null] {
        let mut lying = secret();
        lying["kind"] = kind;
        assert_clean(&scrub("Secret", lying));
    }
}

#[test]
fn list_items_without_a_kind_are_secrets_too() {
    let mut item = secret();
    item.as_object_mut().unwrap().remove("kind");
    let list = json!({ "kind": "SecretList", "metadata": {}, "items": [item, secret()] });
    for context in ["Secret", "SomethingElse"] {
        let mut list = list.clone();
        if context == "SomethingElse" {
            // Embedded: no discovery name, only the list's own.
            list = json!({ "wrapped": list });
        }
        let answer = scrub(context, list);
        assert_clean(&answer);
    }
}

#[test]
fn a_mixed_list_hides_only_its_secrets() {
    let list = json!({ "kind": "List", "items": [
        { "kind": "ConfigMap", "metadata": { "name": "c" }, "data": { "mode": "fast" } },
        secret(),
    ]});
    for answer in [
        scrub("List", list.clone()),
        scrub("Other", json!({ "spec": list })),
    ] {
        assert_clean(&answer);
        assert!(answer.to_string().contains("fast"), "{answer}");
    }
}

#[test]
fn a_secret_embedded_in_another_object_is_found_at_any_depth() {
    let wrapper = json!({ "kind": "Bundle", "spec": { "objects": [{ "inner": secret() }] } });
    let answer = scrub("Bundle", wrapper);
    assert_clean(&answer);
    assert_eq!(
        answer["spec"]["objects"][0]["inner"]["data_keys"],
        json!(["extra", "password"])
    );
}

#[test]
fn manifest_text_in_a_string_is_withheld_whole() {
    let yaml = format!("apiVersion: v1\nkind: Secret\nstringData:\n  password: {VALUE}\n");
    let compact = secret().to_string();
    let twice = Value::String(compact.clone()).to_string();
    for text in [
        yaml.clone(),
        format!("a: 1\n---\n- kind: 'Secret'\n  x: {VALUE}"),
        compact,
        twice,
        format!("kind: SecretList\nitems: [{VALUE}]"),
    ] {
        let map = json!({ "metadata": { "name": "c" }, "data": { "all.yaml": text } });
        let answer = scrub("ConfigMap", map);
        assert_clean(&answer);
        assert_eq!(answer["data"]["all.yaml"], TEXT_WITHHELD);
    }
}

#[test]
fn a_packed_release_in_a_config_map_is_withheld() {
    let map = json!({
        "metadata": { "name": "r", "labels": { "owner": "helm" } },
        "data": { "release": VALUE },
    });
    assert_clean(&scrub("ConfigMap", map));
}

#[test]
fn applied_copies_and_managed_fields_go_from_every_kind() {
    let object = json!({ "metadata": {
        "name": "d", "managedFields": [{ "manager": "x" }],
        "annotations": {
            "kubectl.kubernetes.io/last-applied-configuration": "{}",
            "objectset.rio.cattle.io/applied": "H4sI",
            "team": "web",
        },
    }});
    let answer = scrub("Deployment", object);
    assert_eq!(
        answer["metadata"],
        json!({ "name": "d", "annotations": { "team": "web" } })
    );
}

/// A reference to a Secret names it and is how a reader finds it.
#[test]
fn references_and_lookalikes_are_untouched() {
    let object = json!({
        "metadata": { "name": "x" },
        "status": { "resources": [{ "kind": "Secret", "name": "db" }] },
        "note": "kind: SecretStore",
        "env": [{ "valueFrom": { "secretKeyRef": { "name": "db", "key": "password" } } }],
    });
    assert_eq!(scrub("Application", object.clone()), object);
}

proptest::proptest! {
    /// Wherever a Secret sits in nested objects and lists, its value is gone.
    #[test]
    fn no_nesting_hides_a_secret_from_the_scrubber(
        path in proptest::collection::vec(0u8..3, 0..8),
        kind in "[A-Z][a-z]{0,8}",
    ) {
        let nested = path.into_iter().fold(secret(), |inner, step| match step {
            0 => json!({ "spec": inner }),
            1 => json!([{ "a": 1 }, inner]),
            _ => json!({ "kind": "List", "items": [inner] }),
        });
        assert_clean(&scrub(&kind, nested));
    }
}
