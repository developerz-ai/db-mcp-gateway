//! What an answer is charged while a client reads it, or does not.

use std::time::Duration;

use axum::extract::Request;
use futures::StreamExt;

use super::*;
use crate::exec::answer_memory::{AnswerBudget, AnswerShare, Full};
use crate::mcp::in_flight::InFlight;
use crate::transport::write_out::{Connection, Deadlines, Held, hold};

const MIB: usize = 1024 * 1024;

/// A tool result of `bytes` on its way to a client, and what it is charged to:
/// the one caller has `half`.
fn charged(bytes: usize, half: usize) -> (Response, AnswerBudget, AnswerShare) {
    let budget = AnswerBudget::new(2 * half);
    let share = budget.share();
    let memory = budget.call(&share);
    memory.hold(bytes).expect("room for one answer");
    let result = jsonrpc::Response::tool(json!(1), "x".repeat(bytes).into());
    let held = Held {
        request: InFlight::new(()),
        memory: Some(memory.clone()),
    };
    let connection = Connection::of(&Request::new(Body::empty()));
    let response = answer(result, Some(memory));
    let response = hold(response, held, connection, Deadlines::default());
    (response, budget, share)
}

/// Handing the last frame over ends the answer, not its charge: the frames
/// are as much memory as the answer was.
#[tokio::test]
async fn a_small_unread_answer_is_charged_until_its_last_frame_is_written() {
    const ANSWER: usize = 80 * 1024;
    let (response, budget, share) = charged(ANSWER, 300 * 1024);
    let mut body = response.into_body().into_data_stream();
    let mut unwritten = Vec::new();
    while let Some(frame) = body.next().await {
        unwritten.push(frame.expect("a frame"));
    }
    let bytes: usize = unwritten.iter().map(axum::body::Bytes::len).sum();
    assert!(bytes > ANSWER, "all of it is handed over");
    assert_eq!(budget.call(&share).hold(ANSWER), Err(Full::Caller));

    drop(unwritten);
    let given_back = async {
        while budget.call(&share).hold(ANSWER).is_err() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let given_back = tokio::time::timeout(Duration::from_secs(20), given_back).await;
    given_back.expect("the charge ends with the last frame");
}

/// What has been read makes room for others before the rest is.
#[tokio::test]
async fn the_charge_of_an_answer_falls_as_it_is_read() {
    let (response, budget, share) = charged(10 * MIB, 12 * MIB);
    let mut body = response.into_body().into_data_stream();
    let mut read = 0;
    while let Some(frame) = body.next().await {
        read += frame.expect("a frame").len();
        let other = budget.call(&share).hold(5 * MIB);
        // 12 less 5 leaves 7 for this one: 10 at first, 3 near the end.
        match read / MIB {
            0..2 => assert_eq!(other, Err(Full::Caller), "at {read}"),
            7.. => assert_eq!(other, Ok(()), "at {read}"),
            _ => {}
        }
    }
    assert!(read > 10 * MIB);
}
