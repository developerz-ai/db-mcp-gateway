use mongodb::bson::{
    Binary, Bson, DateTime, Decimal128, Document, JavaScriptCodeWithScope, RawDocumentBuf, Regex,
    Timestamp, doc, oid::ObjectId,
};
use serde_json::json;

use super::*;
use crate::exec::answer_memory::AnswerBudget;
use crate::exec::budget::ResultBudget;
use crate::exec::counting_allocator::measure;
use crate::exec::weight::heap_bytes;

/// Renders, and claims what `push` will weigh the row by; the same from the
/// raw bytes and from what the driver decodes them to.
fn rendered(document: Document) -> Value {
    let raw = RawDocumentBuf::try_from(&document).expect("encodes");
    let budget = ResultBudget::new(1);
    let mut weight = RowWeight::new(&budget);
    let rendered = raw_to_json(&raw, &mut weight).expect("renders");
    assert_eq!(weight.used, value_size(&rendered));

    let mut again = RowWeight::new(&budget);
    let decoded = decoded_to_json(Bson::Document(document), &mut again).expect("renders");
    // As text: the order of keys counts.
    assert_eq!(decoded.to_string(), rendered.to_string());
    assert_eq!((again.used, again.claims), (weight.used, weight.claims));
    rendered
}

#[test]
fn non_finite_doubles_render_as_extended_json_never_null() {
    let doc = doc! {
        "nan": f64::NAN,
        "inf": f64::INFINITY,
        "ninf": f64::NEG_INFINITY,
        "nested": { "list": [1.5, f64::NAN, { "deep": f64::INFINITY }] },
        "null": Bson::Null,
    };
    assert_eq!(
        rendered(doc),
        json!({
            "nan": { "$numberDouble": "NaN" },
            "inf": { "$numberDouble": "Infinity" },
            "ninf": { "$numberDouble": "-Infinity" },
            "nested": { "list": [1.5, { "$numberDouble": "NaN" }, { "deep": { "$numberDouble": "Infinity" } }] },
            "null": null,
        })
    );
}

/// The scope is the one value besides a document or an array that nests
/// doubles; it must not fall back to serde's `null`.
#[test]
fn non_finite_doubles_in_a_code_scope_render_as_extended_json() {
    let code = Bson::JavaScriptCodeWithScope(JavaScriptCodeWithScope {
        code: "x".into(),
        scope: doc! {
            "nan": f64::NAN,
            "nested": [f64::NEG_INFINITY, { "deep": f64::INFINITY }],
            "inner": Bson::JavaScriptCodeWithScope(JavaScriptCodeWithScope {
                code: "y".into(),
                scope: doc! { "nan": f64::NAN, "n": 1 },
            }),
        },
    });
    assert_eq!(
        rendered(doc! { "list": [code] })["list"],
        json!([{
            "$code": "x",
            "$scope": {
                "nan": { "$numberDouble": "NaN" },
                "nested": [{ "$numberDouble": "-Infinity" }, { "deep": { "$numberDouble": "Infinity" } }],
                "inner": { "$code": "y", "$scope": { "nan": { "$numberDouble": "NaN" }, "n": 1 } },
            },
        }])
    );
}

/// 200 levels is the server's default nesting limit, on a worker thread's
/// stack and in an unoptimised build.
#[test]
fn scopes_nested_to_the_servers_limit_render_in_order() {
    const LEVELS: usize = 200;
    let rendered = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            let nested = (0..LEVELS).fold(doc! { "nan": f64::NAN }, |scope, _| {
                doc! { "z": 1, "c": Bson::JavaScriptCodeWithScope(JavaScriptCodeWithScope { code: "x".into(), scope }) }
            });
            let mut value = &rendered(nested);
            for _ in 0..LEVELS {
                let code = value["c"].as_object().expect("a code object");
                assert!(code.keys().eq(["$code", "$scope"]));
                value = &code["$scope"];
            }
            value.clone()
        })
        .expect("spawns")
        .join();
    assert_eq!(
        rendered.expect("the stack holds"),
        json!({ "nan": { "$numberDouble": "NaN" } })
    );
}

/// The walk keeps serde's rendering for everything else, key order
/// included.
#[test]
fn other_values_keep_their_extended_json_shape() {
    let oid = ObjectId::parse_str("507f1f77bcf86cd799439011").expect("oid");
    let doc = doc! { "z": 1_i32, "a": 2_i64, "id": oid, "s": "x", "f": -0.25 };
    let rendered = rendered(doc);
    assert_eq!(
        rendered,
        json!({ "z": 1, "a": 2, "id": { "$oid": "507f1f77bcf86cd799439011" }, "s": "x", "f": -0.25 })
    );
    let keys: Vec<_> = rendered.as_object().expect("object").keys().collect();
    assert_eq!(keys, ["z", "a", "id", "s", "f"]);
}

/// Reading the raw bytes changes the cost, never the text: every BSON
/// type renders as the driver's own serde impl spells it.
#[test]
fn every_type_renders_as_the_driver_spells_it() {
    let every = doc! {
        "double": 1.5, "whole": 2.0, "string": "s", "bool": true, "null": Bson::Null,
        "int": 7_i32, "long": i64::MAX, "array": [1, "a", { "b": [] }], "document": {},
        "oid": ObjectId::new(),
        "date": DateTime::from_millis(1_700_000_000_123),
        "ancient": DateTime::from_millis(-1),
        "decimal": "1.10".parse::<Decimal128>().expect("decimal"),
        "binary": Binary { subtype: BinarySubtype::Uuid, bytes: vec![7; 16] },
        "generic": Binary { subtype: BinarySubtype::Generic, bytes: vec![0, 7, 255] },
        "old": Binary { subtype: BinarySubtype::BinaryOld, bytes: vec![1; 5] },
        "own": Binary { subtype: BinarySubtype::UserDefined(0x80), bytes: Vec::new() },
        "nan": f64::NAN,
        "regex": Regex { pattern: "^a".try_into().expect("pattern"), options: "i".try_into().expect("options") },
        "timestamp": Timestamp { time: 1, increment: 2 },
        "code": Bson::JavaScriptCode("x".into()),
        "symbol": Bson::Symbol("y".into()),
        "undefined": Bson::Undefined, "min": Bson::MinKey, "max": Bson::MaxKey,
    };
    let mut spelled = serde_json::to_value(&every).expect("serializes");
    // The one the driver's impl loses.
    spelled["nan"] = json!({ "$numberDouble": "NaN" });
    let raw = RawDocumentBuf::try_from(&every).expect("encodes");
    let budget = ResultBudget::new(1);
    let mut weight = RowWeight::new(&budget);
    let render = || raw_to_json(&raw, &mut weight).expect("renders");
    let (rendered, held, _) = measure(render);
    // As text: the order of keys counts.
    assert_eq!(rendered.to_string(), spelled.to_string());
    assert_eq!(heap_bytes(&rendered), held, "weighed as it was allocated");
    assert_eq!(weight.used, value_size(&rendered));
    assert_eq!(self::rendered(every), rendered);
}

/// The one type the driver gives no way to make, nor to read the text of.
fn pointer_to(namespace: &str) -> RawDocumentBuf {
    let text = [namespace.as_bytes(), &[0]].concat();
    let length = i32::try_from(text.len()).expect("fits");
    let value = [&length.to_le_bytes()[..], &text, &[7; 12]].concat();
    let element = [&[0x0c, b'v', 0][..], &value, &[0]].concat();
    let whole = i32::try_from(element.len() + 4).expect("fits");
    let document = [&whole.to_le_bytes()[..], &element].concat();
    RawDocumentBuf::from_bytes(document).expect("a document")
}

#[test]
fn a_pointer_is_spelled_as_the_driver_does_and_weighed_by_its_text() {
    let id = "07".repeat(12);
    for namespace in ["db.c", "a\"b\n", &"\u{1}".repeat(10_000)] {
        let raw = pointer_to(namespace);
        let budget = ResultBudget::new(1);
        let mut weight = RowWeight::new(&budget);
        let rendered = raw_to_json(&raw, &mut weight).expect("renders");
        assert_eq!(
            rendered,
            json!({ "v": { "$dbPointer": { "$ref": namespace, "$id": { "$oid": id } } } })
        );
        assert!(weight.used >= value_size(&rendered));
    }
}

/// One value that is most of its document, of each type that can be: refused
/// from its length, before it is copied or encoded.
#[tokio::test]
async fn a_large_value_without_room_is_not_copied() {
    const MIB: usize = 1024 * 1024;
    let text = || "x".repeat(4 * MIB);
    let binary = |subtype| {
        let bytes = vec![7; 4 * MIB];
        Bson::Binary(Binary { subtype, bytes })
    };
    let pattern = text().try_into().expect("pattern");
    let options = "i".try_into().expect("options");
    let code = |code, scope| Bson::JavaScriptCodeWithScope(JavaScriptCodeWithScope { code, scope });
    for value in [
        binary(BinarySubtype::Generic),
        binary(BinarySubtype::Uuid),
        Bson::String(text()),
        Bson::Symbol(text()),
        Bson::JavaScriptCode(text()),
        code(text(), doc! {}),
        code("x".into(), doc! { "s": text() }),
        Bson::RegularExpression(Regex { pattern, options }),
    ] {
        let kind = value.element_type();
        let document = doc! { "v": value };
        let raw = RawDocumentBuf::try_from(&document).expect("encodes");
        is_refused_uncopied(&format!("{kind:?}"), |weight| raw_to_json(&raw, weight)).await;
        // The driver's own, by itself and inside another.
        for value in [document["v"].clone(), Bson::Array(vec![document.into()])] {
            let render = |weight: &mut RowWeight<'_>| decoded_to_json(value, weight);
            is_refused_uncopied(&format!("decoded {kind:?}"), render).await;
        }
    }
    let raw = pointer_to(&text());
    is_refused_uncopied("DbPointer", |weight| raw_to_json(&raw, weight)).await;
    let nulls = Bson::Array(vec![Bson::Null; 100_000]);
    is_refused_uncopied("nulls", |weight| decoded_to_json(nulls, weight)).await;
}

/// `render` where a caller's share is 2 MiB.
async fn is_refused_uncopied(
    kind: &str,
    render: impl FnOnce(&mut RowWeight<'_>) -> Result<Value, Unrendered>,
) {
    let shared = AnswerBudget::new(4 * 1024 * 1024);
    let rendering = async {
        let budget = ResultBudget::new(1);
        let mut weight = RowWeight::new(&budget);
        let (rendered, _, most) = measure(|| render(&mut weight));
        assert!(matches!(rendered, Err(Unrendered::TooLarge)), "{kind}");
        assert!(most < 64 * 1024, "{kind}: {most} bytes on the way");
    };
    shared.call(&shared.share()).scope(rendering).await;
}
