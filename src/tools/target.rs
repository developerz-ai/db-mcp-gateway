//! The per-DB tool preamble: find the `(server, database)` the caller named,
//! authorize the action on it, and apply the grant's constraints.

use crate::audit::{self, CallIntent};
use crate::authz::{self, Decision};
use crate::config::{Action, Constraints, Database, Grant, Server};
use crate::exec::sql_guard::Access;

use super::ToolCtx;
use super::audit_dispatch::decision;
use super::audit_dispatch::{AuditHeader, Outcome, OutcomeCode, Reply, error_outcome};
use super::refusal::{Asked, refuse};

/// A configured target the caller holds a grant on, with the merged
/// constraints of every grant that applies (most restrictive wins).
#[derive(Debug)]
pub(super) struct Target<'a> {
    pub server: &'a Server,
    pub database: &'a Database,
    pub constraints: Constraints,
    pub authorization: decision::Decision,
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
    let mut references = Vec::new();
    let result = authz::decide(
        authz::matching_grants(
            ctx.identity,
            action,
            (&server.name, &database.name),
            &ctx.config.permissions,
            db_grants,
            chrono::Utc::now(),
        )
        .inspect(|held| references.extend(decision::reference(ctx.config, db_grants, *held))),
    );
    match result {
        Decision::Allow { constraints } => Some(Target {
            server,
            database,
            constraints,
            authorization: decision::evaluated(ctx.config, references),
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
    record_authorized_intent_on(
        ctx,
        header,
        target.server,
        &target.database.name,
        access,
        params,
        Some(target.authorization.clone()),
    )
    .await
}

/// Record a database or cluster target. A cluster's scope takes the database column.
pub(super) async fn record_authorized_intent_on(
    ctx: ToolCtx<'_>,
    header: &AuditHeader<'_>,
    server: &Server,
    scope: &str,
    access: Access,
    params: Option<&[serde_json::Value]>,
    authorization: Option<decision::Decision>,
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
    audit::intent::record_authorized(
        ctx.state_db,
        &intent,
        params,
        authorization
            .as_ref()
            .map(|decision| (&decision.grants, &decision.version)),
    )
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
    })?;
    if let Some(authorization) = authorization {
        decision::approve(authorization);
    }
    Ok(())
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
/// and the caller gave none (or a blank one), or violates a required format.
/// Applies to every tool that
/// reaches the target DB, so no tool is a reason-free side door.
pub(super) fn ensure_reason(
    constraints: &Constraints,
    reason: Option<&str>,
) -> Result<(), Box<Outcome>> {
    if !constraints.requires_reason() {
        return Ok(());
    }
    let Some(reason) = reason.filter(|reason| !reason.trim().is_empty()) else {
        return Err(Box::new(error_outcome(
            OutcomeCode::ReasonRequired,
            "policy requires a `reason` for this server/database",
        )));
    };
    if !constraints.reason_patterns.matches(reason) {
        let mut outcome = error_outcome(
            OutcomeCode::ReasonRequired,
            "the `reason` does not match the format required by policy",
        );
        const SHOWN_PATTERNS: usize = 4;
        let sources = constraints.reason_patterns.sources();
        let remaining = sources.len().saturating_sub(SHOWN_PATTERNS);
        let examples = sources
            .take(SHOWN_PATTERNS)
            .map(|source| format!("{:?}", crate::config::shown(source)))
            .collect::<Vec<_>>()
            .join(", ");
        let more = if remaining == 0 {
            String::new()
        } else {
            format!("; ask the operator for the other {remaining} patterns")
        };
        outcome.reply = Reply::Directed(format!(
            "call again with a `reason` matching every required pattern: {examples}{more}"
        ));
        return Err(Box::new(outcome));
    }
    Ok(())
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
    fn format_requires_nonblank_untrimmed_text_matching_every_pattern() {
        use crate::config::schema::ReasonPatterns;

        let constraints = Constraints {
            reason_patterns: ReasonPatterns::from_sources(["^INC-[0-9]+", "approved$"]),
            ..Constraints::default()
        };
        let blank = ensure_reason(&constraints, Some(" \n")).unwrap_err();
        assert!(matches!(blank.reply, Reply::ToolError));
        assert!(ensure_reason(&constraints, None).is_err());
        for reason in ["INC-42 pending", "not approved", " INC-42 approved"] {
            let rejected = ensure_reason(&constraints, Some(reason)).unwrap_err();
            assert_eq!(rejected.code, OutcomeCode::ReasonRequired);
            let Reply::Directed(hint) = rejected.reply else {
                panic!("the pattern refusal must give a directed hint");
            };
            assert!(hint.contains("^INC-") && hint.contains("approved$"));
            assert!(!hint.contains(reason));
        }
        assert!(ensure_reason(&constraints, Some("INC-42 approved")).is_ok());

        let hidden = "dbmcp_svc_example";
        let constraints = Constraints {
            reason_patterns: ReasonPatterns::from_sources([hidden, "first\nsecond"]),
            ..Constraints::default()
        };
        let rejected = ensure_reason(&constraints, Some("other")).unwrap_err();
        let Reply::Directed(hint) = rejected.reply else {
            panic!("the pattern refusal must give a directed hint");
        };
        assert!(!hint.contains(hidden) && !hint.contains('\n'));
        assert!(hint.contains("first\\nsecond"));
    }
}
