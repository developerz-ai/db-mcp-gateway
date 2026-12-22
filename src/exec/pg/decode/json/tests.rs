use serde_json::json;

use super::*;
use crate::exec::adapter::MAX_RESULT_BYTES;
use crate::exec::answer_memory::{AnswerBudget, Full};
use crate::exec::budget::ResultBudget;
use crate::exec::counting_allocator::measure;
use crate::exec::weight::{BUFFER_OVERHEAD, heap_bytes};

#[test]
fn a_cell_that_fits_parses_like_serde_json() {
    let text = br#"{"b": [1, -2, 3.5, "x\ny", null, true], "a": {"k": 18446744073709551615}}"#;
    let budget = ResultBudget::new(10);
    let mut weight = RowWeight::new(&budget);
    let want: Value = serde_json::from_slice(text).expect("valid JSON");
    let JsonCell::Value(parsed) = parse(text, &mut weight) else {
        panic!("a small cell fits");
    };
    // Compared as text: key order is the document's, and `Value`
    // equality would not see a reordering.
    assert_eq!(parsed.to_string(), want.to_string());
    // Charged exactly what `push` will weigh.
    let nodes = 10 * size_of::<Value>();
    let keys = 3 * (size_of::<String>() + 1);
    assert_eq!(weight.used, nodes + keys + "x\ny".len());
}

#[test]
fn the_parse_stops_at_the_node_that_does_not_fit() {
    // 4 MB on the wire — inside the byte cap — and 64 MB decoded.
    let elements = 2 * MAX_RESULT_BYTES / size_of::<Value>();
    let text = format!("[{}0]", "0,".repeat(elements - 1));
    assert!(text.len() < MAX_RESULT_BYTES);
    let budget = ResultBudget::new(10);
    let mut weight = RowWeight::new(&budget);
    assert_eq!(parse(text.as_bytes(), &mut weight), JsonCell::OverBudget);
    assert!(
        weight.used <= MAX_RESULT_BYTES + size_of::<Value>(),
        "parsed on past the budget: {} bytes",
        weight.used
    );
}

/// What a cell of small values takes in memory for each byte it weighs against
/// the cap: the figures in the table of `answer_memory`. It is charged exactly
/// that once it is parsed, and never less on the way.
#[test]
fn a_cell_takes_up_to_twice_its_weight_and_is_charged_for_it() {
    let nested = format!("{}1{}", r#"{"a":"#.repeat(100), "}".repeat(100));
    let record = r#"{"id":7,"name":"a name","price":12.5,"tags":["x","y"]}"#;
    for (item, most) in [
        ("1", 1.1),
        ("[1]", 1.1),
        ("\"a text of some length, as most are\"", 1.2),
        ("\"a\"", 1.5),
        (record, 1.6),
        (r#"{"a":1}"#, 1.7),
        (r#"{"a":"a"}"#, 1.9),
        (nested.as_str(), 2.2),
    ] {
        let items = vec![item; 200_000 / item.len()];
        let text = format!("[{}]", items.join(","));
        let budget = ResultBudget::new(10);
        let mut weight = RowWeight::new(&budget);
        let (cell, held, _) = measure(|| parse(text.as_bytes(), &mut weight));
        let JsonCell::Value(value) = cell else {
            panic!("{item} fits");
        };
        assert_eq!(heap_bytes(&value), held, "{item}");
        let times = held as f64 / weight.used as f64;
        assert!(times <= most, "{item}: {times:.2} times its weight");
        let reserved = weight.used + weight.claims * BUFFER_OVERHEAD;
        assert!(held <= reserved, "{item}: {held}, reserved {reserved}");
    }
}

/// Of a cell there is no memory for, no more is built than there is memory:
/// 1 MiB of text would be 40 of small objects.
#[tokio::test]
async fn the_parse_stops_when_the_memory_runs_out() {
    let shared = AnswerBudget::new(8 * 1024 * 1024);
    let call = shared.call(&shared.share());
    let memory = call.clone();
    let text = format!("[{}0]", r#"{"a":1},"#.repeat(128 * 1024));
    let parsing = async {
        let budget = ResultBudget::new(10);
        let mut weight = RowWeight::new(&budget);
        let (cell, _, most) = measure(|| parse(text.as_bytes(), &mut weight));
        assert_eq!(cell, JsonCell::OverBudget);
        assert_eq!(memory.refused(), Some(Full::Caller));
        // The caller's half, and the copy of the array that was growing.
        assert!(most < 10 * 1024 * 1024, "{most} bytes on the way");
    };
    call.scope(parsing).await;
}

/// `json` (not `jsonb`) stores duplicate keys as written. 4 MB of one
/// repeated key decodes to a single entry, so it is not over budget.
#[test]
fn a_replaced_duplicate_key_is_not_charged() {
    let repeats = MAX_RESULT_BYTES / 16;
    let text = format!(r#"{{{}"k":[2,"last"]}}"#, r#""k":[1,"x"],"#.repeat(repeats));
    assert!(text.len() < MAX_RESULT_BYTES);
    let budget = ResultBudget::new(10);
    let mut weight = RowWeight::new(&budget);
    let JsonCell::Value(parsed) = parse(text.as_bytes(), &mut weight) else {
        panic!("only the last entry is held");
    };
    assert_eq!(parsed, json!({"k": [2, "last"]}));
    let nodes = 4 * size_of::<Value>();
    let key = size_of::<String>() + 1;
    assert_eq!(weight.used, nodes + key + "last".len());
}

/// Parses `text` with the budget and asserts the same tree, in the same
/// key order, as `serde_json`'s own parse; returns the bytes charged.
fn parses_like_serde_json(text: &str) -> usize {
    let budget = ResultBudget::new(10);
    let mut weight = RowWeight::new(&budget);
    let JsonCell::Value(parsed) = parse(text.as_bytes(), &mut weight) else {
        panic!("the final object fits");
    };
    let want: Value = serde_json::from_str(text).expect("valid JSON");
    assert_eq!(parsed.to_string(), want.to_string());
    weight.used
}

/// The replaced value is refunded before its replacement is charged: a
/// first value that nearly fills the budget does not truncate a row
/// whose final value is small.
#[test]
fn a_large_value_replaced_by_a_small_one_fits() {
    let big = "x".repeat(MAX_RESULT_BYTES - 1024);
    let text = format!(r#"{{"a":1,"k":"{big}","b":2,"k":"{}"}}"#, "y".repeat(2048));
    let nodes = 4 * size_of::<Value>();
    let keys = 3 * (size_of::<String>() + 1);
    assert_eq!(parses_like_serde_json(&text), nodes + keys + 2048);
}

/// Two values for one key, each fitting alone but not together.
#[test]
fn two_values_for_one_key_that_each_fit_alone_fit() {
    let value = "v".repeat(MAX_RESULT_BYTES * 3 / 5);
    let text = format!(r#"{{"k":"{value}","z":0,"k":"{value}"}}"#);
    let nodes = 3 * size_of::<Value>();
    let keys = 2 * (size_of::<String>() + 1);
    assert_eq!(parses_like_serde_json(&text), nodes + keys + value.len());
}

#[test]
fn malformed_text_is_invalid_not_over_budget() {
    let budget = ResultBudget::new(10);
    for text in [&b"[1, 2"[..], b"{} trailing", b""] {
        let mut weight = RowWeight::new(&budget);
        assert_eq!(parse(text, &mut weight), JsonCell::Invalid, "{text:?}");
    }
    let mut weight = RowWeight::new(&budget);
    assert_eq!(parse(b"7", &mut weight), JsonCell::Value(json!(7)));
}

/// A valid JSON number past `f64` (`jsonb` numbers are `numeric`) keeps its
/// numeral as text, like one `f64` cannot hold exactly — it never sinks the
/// whole cell.
#[test]
fn a_number_past_f64_keeps_its_numeral() {
    let text = br#"{"big": 1e400, "neg": [-2.5E+999, 1.5], "s": "1e400", "tiny": 1e-400}"#;
    let budget = ResultBudget::new(10);
    let mut weight = RowWeight::new(&budget);
    let JsonCell::Value(parsed) = parse(text, &mut weight) else {
        panic!("a valid document parses");
    };
    assert_eq!(
        parsed,
        json!({"big": "1e400", "neg": ["-2.5E+999", 1.5], "s": "1e400", "tiny": "1e-400"})
    );
}
