//! Lines of several streams as one list, and which queries ask for lines.

use super::*;

#[test]
fn only_a_query_for_lines_is_asked_for_fewer() {
    for lines in ["{a=\"b\"} |= `x`", "# a\n #b\r\n ((\n {a=\"b\"} ))"] {
        assert!(asks_for_lines(lines), "{lines}");
    }
    for metric in [
        "(rate({a=\"b\"}[1m]))",
        "# {\nrate({a=\"b\"}[1m])",
        "# {",
        "",
    ] {
        assert!(!asks_for_lines(metric), "{metric}");
    }
}

#[test]
fn lines_of_all_streams_are_merged_newest_first() {
    let streams = [
        json!({ "stream": { "pod": "a" }, "values": [["30", "c"], ["10", "a"]] }),
        json!({ "stream": { "pod": "b" }, "values": [["20", "b"]] }),
    ];
    let (lines, more) = newest_lines(&streams, 9).unwrap();
    let text: Vec<_> = lines.iter().map(|l| l["line"].as_str().unwrap()).collect();
    assert_eq!((text, more), (vec!["c", "b", "a"], false));
    assert_eq!(
        lines[1],
        json!({ "ts_ns": "20", "labels": { "pod": "b" }, "line": "b" })
    );
    let (lines, more) = newest_lines(&streams, 2).unwrap();
    assert_eq!((lines.len(), more), (2, true));
}

/// 16 KiB of labels on 5,000 one-byte lines would be 78 MiB.
#[test]
fn labels_are_weighed_before_they_are_copied() {
    let values: Vec<Value> = (0..5000).map(|n| json!([n.to_string(), "x"])).collect();
    let labels = json!({ "big": "l".repeat(16 * 1024) });
    let (lines, more) =
        newest_lines(&[json!({ "stream": labels, "values": values })], 5000).unwrap();
    assert!(
        more && lines.len() <= RESULT_MAX_BYTES / (16 * 1024),
        "{}",
        lines.len()
    );
    assert_eq!(lines[0]["ts_ns"], "4999");
}

#[test]
fn a_stream_of_another_shape_is_refused() {
    for stream in [
        json!({}),
        json!({ "stream": {} }),
        json!({ "stream": {}, "values": [[1, "x"]] }),
        json!({ "stream": {}, "values": [["1"]] }),
        json!({ "stream": "a", "values": [] }),
    ] {
        let read = newest_lines(std::slice::from_ref(&stream), 9);
        assert!(read.is_none(), "{stream}");
    }
}
