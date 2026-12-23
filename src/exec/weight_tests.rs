//! Against the allocator, not against another calculation.

use serde_json::json;

use super::*;
use crate::exec::counting_allocator::measure;

/// An object of `keys` keys, put in one by one.
fn object(keys: usize) -> Map<String, Value> {
    let entry = |key| (format!("key-{key}"), json!([key]));
    let mut map = Map::new();
    for (key, value) in (0..keys).map(entry) {
        map.insert(key, value);
    }
    map
}

#[test]
fn a_value_weighs_what_was_allocated_for_it() {
    for keys in 0..300 {
        let (map, held, _) = measure(|| to_measure(object(keys)));
        assert_eq!(heap_bytes(&Value::Object(map)), held, "{keys} keys");
    }
    for text in [
        r#"[1, 2, 3, 4, 5]"#,
        r#"["", "a", "0123456789012345678901234567890123456789"]"#,
        r#"{"a": {"b": {"c": [[], {}, [{}]]}}, "d": "e"}"#,
        r#"[{"a": 1}, {"a": 1}, {"a": 1}]"#,
    ] {
        let (value, held, _) = measure(|| {
            let mut value: Value = serde_json::from_str(text).unwrap();
            all_to_measure(&mut value);
            value
        });
        assert_eq!(heap_bytes(&value), held, "{text}");
        assert_eq!(value, serde_json::from_str::<Value>(text).unwrap());
    }
}

#[test]
fn a_row_weighs_its_cells_and_their_buffer() {
    let (row, held, _) = measure(|| vec![json!("0123456789"), json!([1]), Value::Null]);
    let places = 2 * size_of::<Vec<Value>>();
    assert_eq!(row_bytes(&row), held + places);
}

#[test]
fn an_object_made_to_measure_keeps_its_keys_in_their_order() {
    for keys in [0, 1, 2, 3, 5, 8, 15, 29, 200] {
        let grown = object(keys);
        let text = Value::from(grown.clone()).to_string();
        assert_eq!(Value::from(to_measure(grown)).to_string(), text);
    }
}

/// The figures the cap has always used: a heavier weight would cut results
/// that used to come whole.
#[test]
fn the_cap_counts_nodes_and_text_only() {
    assert_eq!(value_size(&json!([1, 2, 3, 4])), 5 * NODE);
    let object = value_size(&json!({"key": "text"}));
    assert_eq!(object, 2 * NODE + size_of::<String>() + 3 + 4);
}
