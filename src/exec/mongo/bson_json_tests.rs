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

/// Renders, and claims what `push` will weigh the row by.
fn rendered(document: Document) -> Value {
    let raw = RawDocumentBuf::try_from(&document).expect("encodes");
    let budget = ResultBudget::new(1);
    let mut weight = RowWeight::new(&budget);
    let rendered = raw_to_json(&raw, &mut weight).expect("renders");
    assert_eq!(weight.used, value_size(&rendered));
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
    let scope = Document::new();
    for value in [
        binary(BinarySubtype::Generic),
        binary(BinarySubtype::Uuid),
        Bson::String(text()),
        Bson::Symbol(text()),
        Bson::JavaScriptCode(text()),
        Bson::JavaScriptCodeWithScope(JavaScriptCodeWithScope {
            code: text(),
            scope,
        }),
        Bson::RegularExpression(Regex { pattern, options }),
    ] {
        let kind = value.element_type();
        let raw = RawDocumentBuf::try_from(&doc! { "v": value }).expect("encodes");
        let shared = AnswerBudget::new(4 * MIB);
        let render = async {
            let budget = ResultBudget::new(1);
            let mut weight = RowWeight::new(&budget);
            let (rendered, _, most) = measure(|| raw_to_json(&raw, &mut weight));
            assert!(matches!(rendered, Err(Unrendered::TooLarge)), "{kind:?}");
            assert!(most < 64 * 1024, "{kind:?}: {most} bytes on the way");
        };
        shared.call(&shared.share()).scope(render).await;
    }
}
