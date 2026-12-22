//! The row cap pushed to the server.

use super::super::bson_json::raw_to_json;
use super::*;
use crate::exec::answer_memory::{AnswerBudget, Full};
use crate::exec::counting_allocator::measure;

#[test]
fn find_limit_is_capped_but_a_smaller_one_kept() {
    let mut cmd = doc! { "find": "c", "limit": 1000 };
    cap_server_side(&mut cmd, "find", 10);
    assert_eq!(cmd.get_i64("limit").ok(), Some(11));
    assert_eq!(cmd.get_i64("batchSize").ok(), Some(11));

    let mut cmd = doc! { "find": "c", "limit": 3 };
    cap_server_side(&mut cmd, "find", 10);
    assert_eq!(cmd.get_i64("limit").ok(), Some(3));

    // `3.0` is 3 to the server, so it is to the gateway.
    let mut cmd = doc! { "find": "c", "limit": 3.0 };
    cap_server_side(&mut cmd, "find", 10);
    assert_eq!(cmd.get_i64("limit").ok(), Some(3));

    // `limit: 0` means "no limit" to mongo — never pass it through.
    let mut cmd = doc! { "find": "c", "limit": 0 };
    cap_server_side(&mut cmd, "find", 0);
    assert_eq!(cmd.get_i64("limit").ok(), Some(1));
}

#[test]
fn aggregate_gets_a_trailing_limit_stage() {
    let mut cmd = doc! { "aggregate": "c", "pipeline": [ { "$match": {} } ], "cursor": {} };
    cap_server_side(&mut cmd, "aggregate", 4);
    let pipeline = cmd.get_array("pipeline").expect("pipeline");
    assert_eq!(
        pipeline.last(),
        Some(&Bson::Document(doc! { "$limit": 5_i64 }))
    );
    assert_eq!(
        cmd.get_document("cursor")
            .expect("cursor")
            .get_i64("batchSize")
            .ok(),
        // One past the limit, so the first reply closes the cursor.
        Some(6)
    );
}

/// Nulls take 9 bytes in a document and 72 as values: refused before they are
/// built, by the result cap or by the memory answers share.
#[tokio::test]
async fn a_document_that_outgrows_its_bytes_is_refused_before_it_is_built() {
    const MIB: usize = 1024 * 1024;
    for (nulls, full) in [(1_800_000, None), (200_000, Some(Full::Caller))] {
        let document = doc! { "a": vec![Bson::Null; nulls] };
        let document = RawDocumentBuf::try_from(&document).unwrap();
        let shared = AnswerBudget::new(16 * MIB);
        let call = shared.call(&shared.share());
        let memory = call.clone();
        let collecting = async {
            let mut budget = ResultBudget::new(10);
            let render = |weight: &mut RowWeight<'_>| raw_to_json(&document, weight);
            let (kept, _, most) = measure(|| keep(&mut budget, render).unwrap());
            assert!(!kept, "{nulls}");
            assert!(most < 12 * MIB, "{nulls}: {most} bytes on the way");
            assert_eq!(memory.refused(), full);
        };
        call.scope(collecting).await;
    }
}
