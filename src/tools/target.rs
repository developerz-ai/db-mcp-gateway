//! The per-DB tool preamble: find the `(server, database)` the caller named,
//! authorize the action on it, and apply the grant's constraints.

use crate::audit::{self, CallIntent};
use crate::authz::{self, Decision};
use crate::config::{Action, Constraints, Database, Grant, Server};
use crate::exec::sql_guard::Access;

use super::ToolCtx;
use super::audit_dispatch::{AuditHeader, Outcome, OutcomeCode, Reply, error_outcome};
use super::refusal::{Asked, refuse};

/// A configured target the caller holds a grant on, with the merged
/// constraints of every grant that applies (most restrictive wins).
#[derive(Debug)]
pub(super) struct Target<'a> {
    pub server: &'a Server,
    pub database: &'a Database,
    pub constraints: Constraints,
}

/// Resolve `(server, database)` and authorize `action` on it. An unknown
/// target and a denied one both yield `None`, so a caller cannot probe for
/// names: the tool answers [`refuse_target`] either way.
pub(super) fn resolve_target<'a>(
    ctx: ToolCtx<'a>,
    db_grants: &[Grant],
    action: Action,
    server_name: &str,
    database_name: &str,
) -> Option<Target<'a>> {
    let server = ctx.config.servers.iter().find(|s| s.name == server_name)?;
    let database = server.databases.iter().find(|d| d.name == database_name)?;
    let decision = authz::evaluate_effective(
        ctx.identity,
        action,
        &server.name,
        &database.name,
        &ctx.config.permissions,
        db_grants,
    );
    match decision {
        Decision::Allow { constraints } => Some(Target {
            server,
            database,
            constraints,
        }),
        Decision::Deny => None,
    }
}

/// The answer when `tool` may not run on `(server, database)`; see [`refuse`].
pub(super) fn refuse_target(
    ctx: ToolCtx<'_>,
    db_grants: &[Grant],
    tool: &'static str,
    server: &str,
    database: &str,
) -> Outcome {
    let asked = Asked {
        tool,
        server,
        database: Some(database),
    };
    refuse(ctx.identity, ctx.config, db_grants, asked)
}

/// Commit the intent row for a call about to reach `target` — phase one of
/// the two-phase audit. Every tool calls this after authz and before it
/// opens the adapter; `Err` carries the `audit_unavailable` outcome and the
/// target call MUST NOT happen. `params` are the values a `run_query` /
/// `explain` binds, kept so a reaped `abandoned` row still has them.
pub(super) async fn record_intent(
    ctx: ToolCtx<'_>,
    header: &AuditHeader<'_>,
    target: &Target<'_>,
    access: Access,
    params: Option<&[serde_json::Value]>,
) -> Result<(), Box<Outcome>> {
    record_intent_on(
        ctx,
        header,
        target.server,
        &target.database.name,
        access,
        params,
    )
    .await
}

/// [`record_intent`] for a target that is not a configured database:
/// `scope` (a cluster's namespace) takes the database column.
pub(super) async fn record_intent_on(
    ctx: ToolCtx<'_>,
    header: &AuditHeader<'_>,
    server: &Server,
    scope: &str,
    access: Access,
    params: Option<&[serde_json::Value]>,
) -> Result<(), Box<Outcome>> {
    let tool = header.tool;
    let intent = CallIntent {
        request_id: ctx.request.request_id,
        user_sub: &ctx.identity.user_sub,
        user_email: &ctx.identity.user_email,
        tool,
        server: &server.name,
        database: scope,
        db_type: Some(super::db_type_label(server.kind)),
        access,
        sql: header.sql,
        reason: header.reason,
        upstream_actor: ctx.request.upstream.actor(),
        upstream_run_id: ctx.request.upstream.run_id(),
    };
    audit::intent::record_with_params(ctx.state_db, &intent, params)
        .await
        .map_err(|err| {
            tracing::error!(
                %err,
                class = %err.class(),
                request_id = %ctx.request.request_id,
                tool,
                "audit intent write failed; refusing target call"
            );
            Box::new(error_outcome(
                OutcomeCode::AuditUnavailable,
                "audit log unavailable; request refused",
            ))
        })
}

/// The upstream run a service-token call claimed, which narrows what
/// `db_activity` lists and `cancel_query` may touch to that run's own
/// statements (spec 14). Attribution only: it filters the caller's own
/// requests further, never widens them. `None` for SSO sessions (their
/// headers are ignored) and for a service call without `x-dbmcp-run-id`.
pub(super) fn run_scope<'a>(ctx: ToolCtx<'a>) -> Option<&'a str> {
    ctx.request.upstream.run_id()
}

const RUN_SCOPED_REFUSED: &str =
    "`run_scoped` needs a service-account call that carries the `x-dbmcp-run-id` header";

/// `Err` with the refusal when the caller passed `run_scoped: true` and
/// `scope` ([`run_scope`]) narrows nothing. A precondition only: it changes no
/// answer, it refuses the one that would have been account-wide. Reads nothing
/// but the call itself, so it comes before any lookup and probes nothing.
pub(super) fn ensure_run_scoped(run_scoped: bool, scope: Option<&str>) -> Result<(), &'static str> {
    if run_scoped && scope.is_none() {
        return Err(RUN_SCOPED_REFUSED);
    }
    Ok(())
}

/// `Err` with the `reason_required` outcome when the grant demands a reason
/// and the caller gave none, a blank one or one that does not match. Applies to every tool that
/// reaches the target DB, so no tool is a reason-free side door.
pub(super) fn ensure_reason(
    constraints: &Constraints,
    reason: Option<&str>,
) -> Result<(), Box<Outcome>> {
    let patterns = constraints.reason_patterns.as_slice();
    if !constraints.requires_reason()
        || reason.is_some_and(|text| {
            !text.trim().is_empty() && patterns.iter().all(|pattern| pattern.is_match(text))
        })
    {
        return Ok(());
    }
    if patterns.is_empty() {
        Err(Box::new(error_outcome(
            OutcomeCode::ReasonRequired,
            "policy requires a `reason` for this server/database",
        )))
    } else {
        let expected = patterns.iter().take(3).map(|pattern| {
            format!("\"{}\"", crate::config::shown(pattern.source()).escape_default())
        }).collect::<Vec<_>>().join(", ");
        let more = if patterns.len() > 3 { ", and other policy patterns" } else { "" };
        let mut outcome = error_outcome(OutcomeCode::ReasonRequired, &format!(
            "policy requires a nonblank `reason` matching all configured patterns: {expected}{more}"
        ));
        outcome.reply = Reply::Hinted("Supply a reason in the expected format, or ask the policy owner for the full requirements.");
        Err(Box::new(outcome))
    }
}

/// `min(caller.unwrap_or(default), grant.unwrap_or(CEILING), CEILING)`.
/// The grant is clamped to [`super::GATEWAY_ROW_LIMIT_CEILING`] first so a
/// grant that declines to set `row_limit` (or one that names a value above
/// the ceiling) still bounds the caller's request — an absent grant used to
/// mean "whatever the caller asks for," including a hostile `limit` near
/// `u32::MAX`.
pub(super) fn effective_row_limit(caller: Option<u32>, grant: Option<u32>, default: u32) -> u32 {
    let grant_capped = grant
        .unwrap_or(super::GATEWAY_ROW_LIMIT_CEILING)
        .min(super::GATEWAY_ROW_LIMIT_CEILING);
    caller.unwrap_or(default).min(grant_capped)
}

#[cfg(test)]
mod tests {
    use super::super::GATEWAY_ROW_LIMIT_CEILING as CEILING;
    use super::*;

    const DEFAULT: u32 = 1000;

    #[test]
    fn effective_row_limit_takes_smaller() {
        assert_eq!(effective_row_limit(Some(10), Some(5), DEFAULT), 5);
        assert_eq!(effective_row_limit(Some(5), Some(10), DEFAULT), 5);
        assert_eq!(effective_row_limit(Some(50), None, DEFAULT), 50);
        assert_eq!(effective_row_limit(None, Some(20), DEFAULT), 20);
        assert_eq!(effective_row_limit(None, None, DEFAULT), DEFAULT);
        assert_eq!(effective_row_limit(None, None, 10), 10);
    }

    /// Regression for the #136 audit finding "caller `limit` unbounded when
    /// the grant sets no `row_limit`": an absent grant must still clamp to
    /// the gateway ceiling, not pass the caller's raw request straight through.
    #[test]
    fn effective_row_limit_clamps_to_gateway_ceiling_when_grant_is_silent() {
        assert_eq!(effective_row_limit(Some(u32::MAX), None, DEFAULT), CEILING);
        assert_eq!(
            effective_row_limit(Some(4_000_000_000), None, DEFAULT),
            CEILING
        );
    }

    /// A grant naming a `row_limit` above the ceiling must still be clamped
    /// down — a grant can only tighten the ceiling, never loosen past it.
    #[test]
    fn effective_row_limit_clamps_grant_above_ceiling() {
        assert_eq!(
            effective_row_limit(Some(u32::MAX), Some(u32::MAX), DEFAULT),
            CEILING
        );
    }

    /// A tight grant still wins even against a hostile caller request.
    #[test]
    fn effective_row_limit_grant_still_wins_under_hostile_caller_request() {
        assert_eq!(effective_row_limit(Some(u32::MAX), Some(7), DEFAULT), 7);
    }

    proptest::proptest! {
        /// Whatever the caller asks for, the effective limit never exceeds
        /// the grant (when set) nor the gateway ceiling.
        #[test]
        fn effective_row_limit_never_exceeds_grant_or_ceiling(
            caller in proptest::option::of(proptest::prelude::any::<u32>()),
            grant in proptest::option::of(proptest::prelude::any::<u32>()),
            default in 1u32..=CEILING,
        ) {
            let bound = grant.unwrap_or(CEILING).min(CEILING);
            proptest::prop_assert!(effective_row_limit(caller, grant, default) <= bound);
        }
    }

    #[test]
    fn run_scoped_is_refused_only_without_a_scope() {
        assert_eq!(
            ensure_run_scoped(true, None),
            Err(RUN_SCOPED_REFUSED),
            "nothing scopes the call"
        );
        assert_eq!(ensure_run_scoped(true, Some("run-a")), Ok(()));
        assert_eq!(ensure_run_scoped(false, None), Ok(()));
        assert_eq!(ensure_run_scoped(false, Some("run-a")), Ok(()));
        assert!(RUN_SCOPED_REFUSED.contains("`run_scoped`"));
    }

    #[test]
    fn ensure_reason_only_rejects_when_required_and_missing() {
        let required = Constraints {
            require_reason: true,
            ..Constraints::default()
        };
        for missing in [None, Some(""), Some("   "), Some("\n\t")] {
            let rejected = ensure_reason(&required, missing).expect_err("rejects");
            assert_eq!(rejected.code, OutcomeCode::ReasonRequired);
        }
        assert!(ensure_reason(&required, Some("incident-42")).is_ok());
        assert!(ensure_reason(&Constraints::default(), None).is_ok());
    }

    #[test]
    fn every_pattern_must_match_the_untrimmed_reason() {
        use crate::config::schema::ReasonPattern;

        let required = Constraints {
            reason_patterns: ["^ TASK-[0-9]+", "approved$"].map(|source| ReasonPattern::parse(source).unwrap()).into_iter().collect(),
            ..Constraints::default()
        };
        for reason in [None, Some("  "), Some(" TASK-1 pending"), Some("TASK-1 approved")] {
            let refusal = ensure_reason(&required, reason).unwrap_err();
            assert_eq!(refusal.code, OutcomeCode::ReasonRequired);
            assert!(matches!(refusal.reply, Reply::Hinted(_)));
            let message = refusal.error_message.unwrap();
            assert!(message.contains("approved$"));
            assert!(!message.contains("TASK-1"));
        }
        assert!(ensure_reason(&required, Some(" TASK-1 approved")).is_ok());
    }
}
