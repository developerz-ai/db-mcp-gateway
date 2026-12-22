use proptest::prelude::*;
use serde_json::json;

use super::*;
use crate::exec::counting_allocator::{held_here, measure};

/// What serde makes of `value` as the text of a tool result.
fn plainly(value: &Value) -> String {
    let quoted = Value::from(value.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

fn check(value: Value) {
    let (text, sent) = (value.to_string(), plainly(&value));
    let mut answer = AnswerText::default();
    answer.push_value(value);
    assert_eq!(answer.text(), text);
    let (bytes, frames) = answer.into_frames();
    assert_eq!(bytes, sent.len());
    let frames: Vec<u8> = frames.flat_map(|frame| frame.bytes).collect();
    assert_eq!(String::from_utf8(frames).expect("UTF-8"), sent);
}

/// Every kind of character JSON treats its own way, and wide ones.
fn awkward() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            Just('"'),
            Just('\\'),
            Just('\n'),
            Just('\u{1}'),
            Just('\u{8}'),
            Just('\u{7f}'),
            Just('é'),
            Just('\u{1f600}'),
            any::<char>(),
        ],
        0..40,
    )
    .prop_map(String::from_iter)
}

fn values() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        awkward().prop_map(Value::from),
        // Long enough to be moved, and to be sent in several parts.
        (awkward(), 0..3000_usize).prop_map(|(text, times)| Value::from(text.repeat(times))),
    ];
    leaf.prop_recursive(4, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::from),
            prop::collection::vec((awkward(), inner), 0..6)
                .prop_map(|fields| Value::Object(fields.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn an_answer_is_byte_for_byte_what_serde_makes_of_it(value in values()) {
        check(value);
    }
}

/// Not twice at any time, and in parts from then on.
#[test]
fn a_large_string_is_moved_not_copied() {
    // Wide characters, so that no part ends where a round number would have it.
    let large = Value::String("\u{20ac}".repeat(3_000_000));
    let mut answer = AnswerText::default();
    let ((), more, most) = measure(|| answer.push_value(large));
    assert!(most <= CUT_BYTES + 2 * STRETCH_ROOM, "{most} at once");
    assert!(more <= 2 * STRETCH_ROOM, "{more} in the end");
    let largest = answer.pieces.iter().map(Piece::held_bytes).max();
    assert!(largest < Some(2 * CUT_BYTES), "{largest:?}");
}

/// Text built from many small values never asks for one large buffer, and
/// takes no more than its length.
#[test]
fn small_values_are_kept_in_short_stretches() {
    let values = vec![json!(vec!["some text"; 50_000]), json!("y".repeat(20_000))];
    let mut answer = AnswerText::default();
    for value in values {
        answer.push_value(value);
    }
    assert!(answer.pieces.len() > 5);
    let longest = answer.pieces.iter().map(Piece::held_bytes).max();
    assert!(longest < Some(2 * STRETCH_BYTES), "{longest:?}");
    let (held, length) = (answer.held_bytes(), answer.text().len());
    assert!(held <= length, "{held} for {length}");
}

/// What is said to be left is what is there: the rest has gone with the
/// frames, however slowly those are taken.
#[test]
fn an_answer_is_given_back_as_it_is_sent() {
    let mut answer = AnswerText::default();
    answer.push_value(json!(["x".repeat(5_000_000), vec!["y"; 200_000]]));
    let whole = answer.held_bytes();
    let (_, mut frames) = answer.into_frames();
    let (mut last, before) = (whole, held_here());
    // The frame itself is dropped here: what is freed is of the answer.
    while let Some(left) = frames.next().map(|frame| frame.left) {
        assert!(left <= last && last - left < 2 * CUT_BYTES, "all at once");
        last = left;
        let freed = usize::try_from(before - held_here()).expect("only given back");
        assert!(freed >= whole - left, "{freed} of {} freed", whole - left);
    }
    assert_eq!(last, 0);
}
