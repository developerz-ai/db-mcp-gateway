use serde_json::json;

use super::*;
use crate::exec::answer_memory::AnswerBudget;
use crate::exec::counting_allocator::measure;

/// An event and a pod as clusters write them, `managedFields` and all.
fn objects() -> [Value; 2] {
    let owned = json!({
        "apiVersion": "v1", "fieldsType": "FieldsV1", "manager": "kubelet", "operation": "Update",
        "time": "2026-01-02T03:04:05Z",
        "fieldsV1": { "f:metadata": { "f:labels": { ".": {}, "f:app": {} } }, "f:count": {} },
    });
    let metadata = json!({
        "name": "web-7d9f8b6c5-x2x4z.17c0a1b2c3d4e5f6", "namespace": "web",
        "uid": "0b5e0f0a-5a55-4c1a-9c0e-3a1f6a2b7c8d", "resourceVersion": "123456789",
        "creationTimestamp": "2026-01-02T03:04:05Z", "managedFields": [owned],
        "labels": { "app": "web", "pod-template-hash": "7d9f8b6c5" },
    });
    let event = json!({
        "metadata": metadata, "reason": "BackOff", "type": "Warning", "count": 17,
        "message": "Back-off restarting failed container main in pod web-7d9f8b6c5-x2x4z_web",
        "involvedObject": { "kind": "Pod", "namespace": "web", "name": "web-7d9f8b6c5-x2x4z" },
        "source": { "component": "kubelet", "host": "node-1" },
        "firstTimestamp": "2026-01-02T03:04:05Z", "lastTimestamp": "2026-01-02T04:04:05Z",
    });
    let pod = json!({
        "metadata": metadata,
        "spec": { "containers": [{
            "name": "main", "image": "registry.example.com/web:1.2.3",
            "env": [{ "name": "A", "value": "b" }, { "name": "C", "value": "d" }],
            "ports": [{ "containerPort": 8080, "protocol": "TCP" }],
            "resources": { "limits": { "memory": "512Mi" }, "requests": { "cpu": "100m" } },
        }] },
        "status": { "phase": "Running", "conditions": [{ "type": "Ready", "status": "True" }] },
    });
    [event, pod]
}

/// The same value as `serde_json` makes of the text, in as little memory as it
/// can take, and charged as much.
#[test]
fn a_tree_is_what_the_text_says_made_to_measure() {
    let [event, pod] = objects();
    let series = json!({ "metric": { "pod": "web-1" },
                         "values": vec![json!([1_767_326_645, "0.0123"]); 400] });
    let small =
        json!([null, true, -1, u64::MAX, 1.5, "", "\u{e9}\n", {}, [], { "a": { "b": [[]] } }]);
    for item in [event, pod, series, small] {
        let text = json!({ "items": vec![item; 50] }).to_string();
        let budget = AnswerBudget::new(80 * 1024 * 1024);
        let memory = budget.call(&budget.share());
        let (made, held, _) = measure(|| tree(text.as_bytes(), Some(&memory)).unwrap());
        assert_eq!(made.to_string(), text);
        assert_eq!(memory.held(), held);
        let (plain, grown, _) = measure(|| serde_json::from_str::<Value>(&text).unwrap());
        assert_eq!(plain, made);
        assert!(
            10 * held < 9 * grown,
            "{held} for {text:.50}, {grown} grown"
        );
    }
}

/// Whatever it is made of: a value without a buffer takes its place in the
/// list all the same, 72 bytes for the two of its text.
#[test]
fn a_tree_without_memory_for_it_is_not_built() {
    let fields: String = (0..200_000).map(|n| format!("\"{n}\":0,")).collect();
    let mut texts = vec![format!("{{{fields}\"end\":0}}")];
    for item in ["\"a\"", "0", "\"\"", "null", "{}", "[]", "[0]", "{\"a\":0}"] {
        let items = format!("{item},").repeat(1_000_000);
        texts.push(format!("[{items}0]"));
    }
    for text in texts {
        let budget = AnswerBudget::new(2 * 1024 * 1024);
        let memory = budget.call(&budget.share());
        let (made, _, most) = measure(|| tree(text.as_bytes(), Some(&memory)));
        assert_eq!(made, Err(ClusterError::NoMemory(Full::Caller)));
        assert!(most < 2 * 1024 * 1024, "{most} bytes of {text:.20}");
        // The reply to a change is read whatever there is.
        assert!(tree(text.as_bytes(), None).is_ok());
    }
}

#[test]
fn text_that_is_not_json_is_malformed() {
    for text in ["", "{", "[1,]", "{} trailing", "\u{1}"] {
        assert_eq!(tree(text.as_bytes(), None), Err(ClusterError::Malformed));
        let page = Page::of(text.as_bytes()).err();
        assert_eq!(page, Some(ClusterError::Malformed));
    }
    assert_eq!(tree(b"\"\xff\"", None), Err(ClusterError::Malformed));
}

#[test]
fn a_page_has_its_objects_and_says_where_the_next_one_goes_on() {
    let of = |page: Value| {
        let text = page.to_string();
        let page = Page::of(text.as_bytes()).ok()?;
        let items: Vec<_> = page
            .items
            .iter()
            .map(|item| item.get().to_owned())
            .collect();
        Some((items, page.next))
    };
    let items = json!([{ "a": 1 }, 2]);
    let both = vec![r#"{"a":1}"#.to_owned(), "2".to_owned()];
    let more = json!({ "kind": "PodList", "metadata": { "continue": "t" }, "items": items });
    assert_eq!(of(more), Some((both.clone(), Some("t".to_owned()))));
    for metadata in [json!({ "continue": "" }), json!({}), json!(null)] {
        let last = json!({ "metadata": metadata, "items": items });
        assert_eq!(of(last), Some((both.clone(), None)), "{metadata}");
    }
    assert_eq!(of(json!({ "items": items })), Some((both, None)));
    // Not a list, whatever else it is.
    for other in [
        json!({}),
        json!({ "items": null }),
        json!({ "items": {} }),
        json!({ "metadata": { "continue": 1 }, "items": [] }),
        json!("a"),
    ] {
        assert_eq!(of(other.clone()), None, "{other}");
    }
}

/// Nothing of it is charged, so it stays small whatever was sent.
#[test]
fn a_page_of_any_size_is_found_in_little_memory() {
    let zeros = "0,".repeat(1_000_000);
    let text = format!(r#"{{"metadata":{{"x":[{zeros}0]}},"items":[{zeros}0]}}"#);
    let (page, _, most) = measure(|| Page::of(text.as_bytes()).unwrap());
    assert_eq!(page.items.len(), PAGE_OBJECTS_MAX);
    assert!(most < 512 * 1024, "{most}");
}
