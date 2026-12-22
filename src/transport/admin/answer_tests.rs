use std::cell::Cell;

use axum::http::StatusCode;

use super::super::grant_view::Each;
use super::*;
use crate::exec::answer_memory::AnswerBudget;

const KIB: usize = 1024;

/// Refused while it is written, not after, and told what helps.
#[tokio::test]
async fn a_text_there_is_no_room_for_is_not_written_to_its_end() {
    let budget = AnswerBudget::new(2 * 1024 * KIB);
    let written = Cell::new(0);
    let items = (0..10_000).map(|_| {
        written.set(written.get() + 1);
        "x".repeat(KIB)
    });
    let memory = budget.uncapped(&budget.share());
    let answer = memory.scope(async { charged(Each(items), "r") }).await;

    let refused = answer.expect_err("10 MiB in 1").into_response();
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(written.get() < 1024, "{} KiB", written.get());
    let body = axum::body::to_bytes(refused.into_body(), 1024).await;
    let body: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
    let message = body["error"]["message"].as_str().expect("a message");
    for helps in ["`limit`", "ANSWER_MEMORY_MIB"] {
        assert!(message.contains(helps), "{message}");
    }
}

/// While the client reads it, its caller pays for the text and not for the rows
/// it was made of.
#[tokio::test]
async fn an_answer_is_charged_as_its_text_once_it_is_written() {
    let budget = AnswerBudget::new(2 * 1024 * KIB);
    let share = budget.share();
    let memory = budget.uncapped(&share);
    let made = memory.clone().scope(async {
        AnswerMemory::charge(300 * KIB).expect("room for the rows");
        charged("x".repeat(400 * KIB), "r")
    });
    let _answer = made.await.expect("room for the text");
    let hold = |bytes| budget.uncapped(&share).hold(bytes);
    assert_eq!(hold(200 * KIB), Ok(()));
    assert_eq!(hold(700 * KIB), Err(Full::Caller), "beside the text");
    // Which goes with the last frame of the answer.
    drop(memory);
    assert_eq!(hold(700 * KIB), Ok(()));
}
