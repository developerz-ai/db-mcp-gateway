//! The steps of `mint_kube_token` around its cluster: record before, confirm
//! after, and end whatever a failed mint left.

use chrono::{DateTime, SecondsFormat, Utc};
use uuid::Uuid;

use crate::exec::k8s::token::SECRET_PREFIX;
use crate::mint::{self, MAX_TTL_SECS, MIN_TTL_SECS};
use crate::state::mints::{self, Full, MAX_LIVE_PER_ACCOUNT, MAX_LIVE_PER_RUN, Mint};
use crate::tools::audit_dispatch::{Outcome, OutcomeCode, WriteState, error_outcome};

use super::call::{Call, Refused};
use super::failure::{refused, with_state};

/// What one mint call asks for.
#[derive(Debug)]
pub(super) struct Request<'a> {
    pub run_id: &'a str,
    pub server: &'a str,
    pub namespace: &'a str,
    pub service_account: &'a str,
    /// Which cluster `server` is right now.
    pub target: &'a str,
    pub expires_at: DateTime<Utc>,
}

/// The life asked for, in seconds; the longest when none is.
pub(super) fn ttl(asked: Option<u32>) -> Result<u32, &'static str> {
    match asked.unwrap_or(MAX_TTL_SECS) {
        ttl @ MIN_TTL_SECS..=MAX_TTL_SECS => Ok(ttl),
        _ => Err("`ttl_seconds` must be from 600 to 3600"),
    }
}

pub(super) fn expiry(ttl_secs: u32) -> DateTime<Utc> {
    Utc::now() + chrono::Duration::seconds(i64::from(ttl_secs))
}

/// The audit row's account of a mint. The value does not exist yet when this is
/// written.
pub(super) fn describe(
    service_account: &str,
    namespace: &str,
    expires_at: DateTime<Utc>,
) -> String {
    format!(
        "mint kube_token subject={service_account} scope={namespace} expires={}",
        stamp(expires_at)
    )
}

pub(super) fn stamp(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Secs, true)
}

impl<'a> Call<'a> {
    /// Commit the row that lets this credential be found again, unless the
    /// run holds too many. After the intent, before the issuer. The name at
    /// the issuer is the request id, so the issuer's own log leads back here.
    pub async fn record(&self, request: Request<'_>) -> Result<Mint, Refused> {
        let request_id = self.ctx.request.request_id;
        let mint = Mint {
            id: Uuid::new_v4(),
            request_id: request_id.to_string(),
            user_sub: self.ctx.identity.user_sub.clone(),
            run_id: request.run_id.to_owned(),
            server_name: request.server.to_owned(),
            namespace: request.namespace.to_owned(),
            service_account: request.service_account.to_owned(),
            handle: format!("{SECRET_PREFIX}{}", request_id.simple()),
            target: request.target.to_owned(),
            expires_at: request.expires_at,
            failures: 0,
        };
        match mints::insert(self.ctx.state_db, &mint).await {
            Ok(Ok(())) => Ok(mint),
            Ok(Err(full)) => Err(too_many(full)),
            Err(err) => Err(self.store_failed(&err, WriteState::NotApplied)),
        }
    }

    /// The issuer confirmed: the credential may be handed out, unless the run
    /// released its credentials while this one was being made.
    pub async fn confirm(&self, mint: &Mint) -> Result<(), Refused> {
        let refusal = match mints::mark_issued(self.ctx.state_db, mint.id).await {
            Ok(true) => return Ok(()),
            Ok(false) => Box::new(error_outcome(
                OutcomeCode::Conflict,
                "the run released its credentials while this one was minted",
            )),
            Err(err) => self.store_failed(&err, WriteState::Unknown),
        };
        Err(self.withdraw(mint, refusal, true).await)
    }

    /// A mint that will not be handed out ends what the issuer may hold; what
    /// is left is the sweep's. `settled`: the issuer has answered. If it has
    /// not it may still act, so finding nothing now proves nothing, and the
    /// sweep looks again later. Nobody has the value either way.
    pub async fn withdraw(&self, mint: &Mint, mut refusal: Refused, settled: bool) -> Refused {
        let ended = mint::release(self.ctx.config, mint).await.is_ok()
            && settled
            && mints::mark_withdrawn(self.ctx.state_db, mint.id)
                .await
                .is_ok();
        if !ended {
            let handed = mints::hand_to_sweep(self.ctx.state_db, mint.id, settled)
                .await
                .is_ok();
            tracing::warn!(
                next_sweep = handed,
                request_id = %self.ctx.request.request_id,
                handle = %mint.handle,
                "failed mint not settled; the sweep will end what it left"
            );
        }
        let state = if ended {
            WriteState::NotApplied
        } else {
            WriteState::Unknown
        };
        with_state(&mut refusal, state);
        refusal
    }

    pub fn store_failed(&self, err: &sqlx::Error, state: WriteState) -> Refused {
        tracing::error!(
            class = %crate::state::connect_error_class(err),
            request_id = %self.ctx.request.request_id,
            "minted credential store failed"
        );
        let mut outcome: Outcome = error_outcome(
            OutcomeCode::Unavailable,
            "minted credential store unavailable",
        );
        with_state(&mut outcome, state);
        Box::new(outcome)
    }
}

fn too_many(full: Full) -> Refused {
    let held = match full {
        Full::Run => format!("this run already holds {MAX_LIVE_PER_RUN} live credentials"),
        Full::Account => {
            format!("this service account already holds {MAX_LIVE_PER_ACCOUNT} live credentials")
        }
    };
    let hint = "use the ones you have, or end them with release_mints and mint again";
    let mut outcome = refused(OutcomeCode::Conflict, &held, hint);
    with_state(&mut outcome, WriteState::NotApplied);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_credential_lives_at_most_an_hour() {
        assert_eq!(ttl(None), Ok(3600));
        assert_eq!(ttl(Some(600)), Ok(600));
        for refused in [0, 599, 3601, u32::MAX] {
            assert!(ttl(Some(refused)).is_err(), "{refused}");
        }
    }
}
