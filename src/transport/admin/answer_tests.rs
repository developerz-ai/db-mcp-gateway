use std::cell::Cell;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Path, Request};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::get;
use futures::StreamExt;
use tower::ServiceExt;

use super::super::grant_view::Each;
use super::*;
use crate::auth::{Identity, IdentityKind, SessionId};
use crate::exec::answer_memory::AnswerBudget;
use crate::transport::limit::{ConcurrencyLimiter, enforce};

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
    let body = to_bytes(refused.into_body(), 1024).await;
    let body: serde_json::Value = serde_json::from_slice(&body.unwrap()).unwrap();
    let message = body["error"]["message"].as_str().expect("a message");
    for helps in ["`limit`", "ANSWER_MEMORY_MIB"] {
        assert!(message.contains(helps), "{message}");
    }
}

/// While the client reads it, its caller pays for the text and not for the rows
/// it was made of. Then for nothing.
#[tokio::test]
async fn an_answer_is_charged_as_its_text_until_it_is_read() {
    let large = || async {
        AnswerMemory::charge(300 * KIB).expect("room for the rows");
        charged("x".repeat(400 * KIB), "r")
    };
    let fits = |Path(kib): Path<usize>| async move {
        let memory = AnswerMemory::current().expect("a caller");
        memory.hold(kib * KIB).is_ok().to_string()
    };
    let limiter = ConcurrencyLimiter::with_caps(4, 4).with_answer_memory(2 * 1024 * KIB);
    let app = Router::new()
        .route("/large", get(large))
        .route("/fits/{kib}", get(fits))
        .layer(from_fn_with_state(Arc::new(limiter), enforce));
    let ask = async |path: &str| {
        let request = Request::get(path).extension(caller()).body(Body::empty());
        app.clone().oneshot(request.unwrap()).await.unwrap()
    };
    let fits = async |kib: usize| {
        let answer = ask(&format!("/fits/{kib}")).await;
        to_bytes(answer.into_body(), 100).await.unwrap() == "true"
    };

    let unread = ask("/large").await;
    // The larger one first: refused, it leaves nothing that the next could meet.
    // With its frames 200 is charged 392: of the 1024 there are 432 left beside
    // the text, and would be 132 beside the rows as well.
    assert!(!fits(700).await, "beside the text");
    assert!(fits(200).await, "the rows are gone");
    // Part by part, as a connection does: more follows once one is let go.
    let mut parts = unread.into_body().into_data_stream();
    let mut read = 0;
    while let Some(part) = parts.next().await {
        read += part.unwrap().len();
    }
    assert_eq!(read, 400 * KIB + 2);
    let given_back = async {
        while !fits(700).await {
            tokio::task::yield_now().await;
        }
    };
    let given_back = tokio::time::timeout(Duration::from_secs(10), given_back).await;
    given_back.expect("nothing is charged for what was read");
}

fn caller() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "caller".into(),
        user_email: "caller@example.com".into(),
        groups: Vec::new(),
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    }
}
