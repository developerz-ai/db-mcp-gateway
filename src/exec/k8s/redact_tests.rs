//! Every road a Secret's or ConfigMap's value could take back to the caller. Each case holds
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
    assert_clean(&scrub("Other", json!({ "wrapped": list })));
    assert_clean(&scrub("Secret", item));
}

/// A list is built anew from its items: what stands beside them is dropped.
#[test]
fn a_nested_list_answers_its_items_and_nothing_beside_them() {
    let pod = json!({ "kind": "Pod", "metadata": { "name": "p" } });
    let list = json!({
        "kind": "PodList",
        "metadata": { "annotations": { "copy": VALUE }, "inner": secret() },
        "extra": VALUE,
        "items": [pod, secret()],
    });
    let answer = scrub("Widget", json!({ "kind": "Widget", "spec": list }));
    assert_clean(&answer);
    let spec = answer["spec"].as_object().unwrap();
    assert_eq!(spec.keys().collect::<Vec<_>>(), ["kind", "items"]);
    assert_eq!(spec["items"][0]["metadata"]["name"], "p");
}

/// What looks like a Secret is treated as one, whatever it is called.
#[test]
fn values_beside_metadata_are_named_not_shown() {
    let template = json!({ "metadata": { "name": "t" }, "data": { "password": VALUE } });
    let bare = json!({ "stringData": { "password": VALUE } });
    for inner in [template, bare] {
        let answer = scrub("ExternalSecret", json!({ "spec": { "template": inner } }));
        assert_clean(&answer);
        assert_eq!(answer["spec"]["template"]["data_keys"], json!(["password"]));
    }
    // Nor does a field the view shows carry more than a name.
    let odd = json!({ "metadata": { "name": { "x": VALUE } }, "type": [VALUE], "data": {} });
    assert_clean(&scrub("ConfigMap", odd));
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

/// No text of a ConfigMap is read, so no spelling of a manifest matters.
#[test]
fn a_config_map_answers_its_key_names_only() {
    let map = json!({
        "metadata": { "name": "c" },
        "data": { "all.yaml": format!("kind: >-\n  Secret\nstringData: {{p: {VALUE}}}") },
        "binaryData": { "release": encoded() },
    });
    let answer = scrub("ConfigMap", map);
    assert_clean(&answer);
    assert_eq!(answer["data_keys"], json!(["all.yaml", "release"]));
}

#[test]
fn manifest_text_in_any_other_string_is_withheld_whole() {
    let compact = secret().to_string();
    let twice = Value::String(compact.clone()).to_string();
    let block = format!("stringData:\n  password: {VALUE}\nkind: >-\n  Secret\n");
    for text in [
        format!("apiVersion: v1\nkind: Secret\nstringData:\n  password: {VALUE}\n"),
        format!("a: 1\n---\n- kind: 'Secret'\n  x: {VALUE}"),
        format!("kind: !!str Secret\nx: {VALUE}"),
        json!({ "manifest": block }).to_string(),
        block,
        compact,
        twice,
        format!("kind: SecretList\nitems: [{VALUE}]"),
    ] {
        let answer = scrub("Widget", json!({ "spec": { "manifest": text } }));
        assert_eq!(answer["spec"]["manifest"], TEXT_WITHHELD);
    }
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
