use std::cell::RefCell;
use std::future::Future;

use serde_json::Value;

use crate::audit::AuditError;
use crate::audit::result_digest::{self, Evidence};

use super::{Outcome, OutcomeCode};

pub(super) type SigningKey<'a> = (&'a str, &'a [u8; 32]);

struct Capture {
    request_id: uuid::Uuid,
    key_id: String,
    key: zeroize::Zeroizing<[u8; 32]>,
    result: RefCell<Option<Result<Evidence, AuditError>>>,
}

tokio::task_local! { static CAPTURE: Capture; }

pub(in crate::tools) fn record(rows: &[Vec<Value>]) {
    let _ = CAPTURE.try_with(|capture| {
        capture.result.borrow_mut().get_or_insert_with(|| {
            result_digest::sign(&capture.request_id, &capture.key_id, &capture.key, rows)
                .map_err(|_| AuditError::ResultDigest)
        });
    });
}

/// A row answer could not be signed. Keep this distinct from a tool that
/// never returns rows, and use the normal audit refusal path.
pub(in crate::tools) fn refuse() {
    let _ = CAPTURE.try_with(|capture| {
        capture.result.replace(Some(Err(AuditError::ResultDigest)));
    });
}

pub(in crate::tools) async fn run(
    request_id: uuid::Uuid,
    key: Option<SigningKey<'_>>,
    work: impl Future<Output = Outcome>,
) -> (Outcome, Result<Option<Evidence>, AuditError>) {
    let Some((id, key)) = key else {
        return (work.await, Ok(None));
    };
    CAPTURE
        .scope(
            Capture {
                request_id,
                key_id: id.to_owned(),
                key: zeroize::Zeroizing::new(*key),
                result: RefCell::default(),
            },
            async {
                let outcome = work.await;
                let result = if matches!(outcome.code, OutcomeCode::Success | OutcomeCode::DryRun) {
                    CAPTURE.with(|capture| capture.result.take().transpose())
                } else {
                    Ok(None)
                };
                (outcome, result)
            },
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::audit_dispatch::{error_outcome, success_outcome};

    #[tokio::test]
    async fn only_successful_work_can_release_captured_evidence() {
        let key = Some(("test", &[9_u8; 32]));
        let (_, failed) = run(uuid::Uuid::nil(), key, async {
            record(&[]);
            error_outcome(OutcomeCode::Cancelled, "cancelled")
        })
        .await;
        assert!(matches!(failed, Ok(None)));

        {
            let mut dropped = std::pin::pin!(run(uuid::Uuid::nil(), key, async {
                record(&[]);
                std::future::pending::<Outcome>().await
            }));
            assert!(futures::poll!(&mut dropped).is_pending());
        }
        let (_, next) = run(uuid::Uuid::nil(), key, async {
            success_outcome(Value::Null, "{}".into(), None, None, None)
        })
        .await;
        assert!(matches!(next, Ok(None)));

        let (_, refused) = run(uuid::Uuid::nil(), key, async {
            refuse();
            success_outcome(Value::Null, "{}".into(), None, None, None)
        })
        .await;
        assert!(matches!(refused, Err(AuditError::ResultDigest)));
    }
}
