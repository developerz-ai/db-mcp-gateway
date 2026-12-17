//! What every cluster tool shares: the audited dispatch, the authorization
//! preamble of each action, and turning a cluster failure into an outcome.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::authz::{self, CLUSTER_WIDE_TARGET, Decision};
use crate::config::{Action, Constraints, KubernetesTarget, Server};
use crate::exec::Access;
use crate::exec::adapter::effective_timeout_ms;
use crate::exec::k8s::ClusterClient;
use crate::mcp::jsonrpc::Response;
use crate::tools::ToolCtx;
use crate::tools::audit_dispatch::{
    AuditHeader, Outcome, OutcomeCode, WriteState, elapsed_ms_since, invalid_arguments,
    run_with_grants, success_outcome,
};
use crate::tools::target::{ensure_reason, record_intent_on, run_scope};

use super::failure::{no_grant, with_state};

/// Most bytes of JSON one cluster answer returns.
pub(super) const RESULT_MAX_BYTES: usize = 1024 * 1024;

/// A finished refusal. Boxed: `Outcome` is large, and this is the cold path.
pub(super) type Refused = Box<Outcome>;
pub(super) type Answer = Result<Outcome, Refused>;

/// A cluster the caller may use this way, with the merged constraints.
#[derive(Debug)]
pub(super) struct Cluster<'a> {
    pub server: &'a Server,
    pub target: &'a KubernetesTarget,
    pub constraints: Constraints,
}

/// One dispatch of one cluster tool.
#[derive(Debug)]
pub(super) struct Call<'a> {
    pub ctx: ToolCtx<'a>,
    pub id: Value,
    pub header: AuditHeader<'a>,
    pub started: Instant,
}

/// The audit header of a cluster call: `scope` (the namespace, or
/// [`CLUSTER_WIDE_TARGET`]) takes the database column, `what` the statement's.
pub(super) fn header<'a>(
    ctx: ToolCtx<'a>,
    tool: &'static str,
    server: &'a str,
    scope: &'a str,
    what: &'a str,
    reason: Option<&'a str>,
) -> AuditHeader<'a> {
    AuditHeader {
        tool,
        server: Some(server),
        database: Some(scope),
        sql: Some(what),
        reason,
        db_type: crate::tools::db_type_for_server(ctx.config, server),
    }
}

/// The cluster block of `server`, whatever the caller may do there: for what
/// is written down before the grant is judged, such as a query.
pub(super) fn target_of<'a>(ctx: ToolCtx<'a>, server: &str) -> Option<&'a KubernetesTarget> {
    let server = ctx.config.servers.iter().find(|s| s.name == server)?;
    server.kubernetes.as_ref()
}

/// Run `work` through the audit chokepoint. No DB grant is loaded: the store
/// cannot hold a cluster action, so YAML is the whole authority.
pub(super) async fn audited<'a, W, Fut>(
    ctx: ToolCtx<'a>,
    id: Value,
    header: AuditHeader<'a>,
    work: W,
) -> Response
where
    W: FnOnce(Call<'a>) -> Fut,
    Fut: Future<Output = Answer>,
{
    run_with_grants(ctx, id, header, Arc::default(), |id, _| {
        let call = Call {
            ctx,
            id,
            header,
            started: Instant::now(),
        };
        // Boxed: see `super::start`.
        let work = Box::pin(work(call));
        async move { work.await.unwrap_or_else(|refused| *refused) }
    })
    .await
}

impl<'a> Call<'a> {
    /// The cluster `server`, when the caller holds `action` there for
    /// `scope`. Unknown, not a cluster and not granted answer alike.
    fn authorize(&self, action: Action, server: &str, scope: &str) -> Result<Cluster<'a>, Refused> {
        let config = self.ctx.config;
        let found = config.servers.iter().find(|s| s.name == server);
        let Some((server, target)) = found.and_then(|s| Some((s, s.kubernetes.as_ref()?))) else {
            return Err(no_grant());
        };
        let decision = authz::evaluate_effective(
            self.ctx.identity,
            action,
            &server.name,
            scope,
            &config.permissions,
            &[],
        );
        match decision {
            Decision::Allow { constraints } => Ok(Cluster {
                server,
                target,
                constraints,
            }),
            Decision::Deny => Err(no_grant()),
        }
    }

    /// `cluster_read` on `scope`.
    pub fn read(&self, server: &str, scope: &str) -> Result<Cluster<'a>, Refused> {
        let cluster = self.authorize(Action::ClusterRead, server, scope)?;
        ensure_reason(&cluster.constraints, self.header.reason)?;
        Ok(cluster)
    }

    /// `cluster_act` on `scope`: also a run to attribute it to, and a reason
    /// whatever the grant says.
    pub fn act(&self, server: &str, scope: &str) -> Result<Cluster<'a>, Refused> {
        let cluster = self.authorize(Action::ClusterAct, server, scope)?;
        self.needs_run()?;
        let always = Constraints {
            require_reason: true,
            ..cluster.constraints.clone()
        };
        ensure_reason(&always, self.header.reason)?;
        Ok(cluster)
    }

    /// `mint` on namespace `scope`, under a run.
    pub fn mint(&self, server: &str, scope: &str) -> Result<Cluster<'a>, Refused> {
        let cluster = self.authorize(Action::Mint, server, scope)?;
        self.needs_run()?;
        ensure_reason(&cluster.constraints, self.header.reason)?;
        Ok(cluster)
    }

    /// An act or a mint must claim its run (spec 14 §Upstream attribution):
    /// without one it could not be traced.
    fn needs_run(&self) -> Result<(), Refused> {
        match run_scope(self.ctx) {
            Some(_) => Ok(()),
            None => Err(self.invalid(
                "this tool needs a service-account call that carries the `x-dbmcp-run-id` header",
            )),
        }
    }

    /// Commit the intent row. On `Err` the cluster MUST NOT be called.
    pub async fn intent(&self, server: &Server, access: Access) -> Result<(), Refused> {
        let scope = self.header.database.unwrap_or(CLUSTER_WIDE_TARGET);
        let written = record_intent_on(self.ctx, &self.header, server, scope, access, None).await;
        written.map_err(|mut refused| {
            if matches!(access, Access::ReadWrite) {
                with_state(&mut refused, WriteState::NotApplied);
            }
            refused
        })
    }

    /// The intent, then a client whose requests share the call's budget.
    pub async fn open(
        &self,
        cluster: &Cluster<'_>,
        access: Access,
    ) -> Result<ClusterClient, Refused> {
        self.intent(cluster.server, access).await?;
        ClusterClient::open(cluster.server, budget(&cluster.constraints))
            .await
            .map_err(|err| match access {
                Access::ReadOnly => self.failed(err),
                Access::ReadWrite => self.unsent(err),
            })
    }

    pub fn invalid(&self, message: &str) -> Refused {
        Box::new(invalid_arguments(self.id.clone(), message))
    }

    /// [`cap`] on what the caller asked for in `field`. Zero is refused: to the
    /// servers behind this it means "no limit".
    pub fn limit(
        &self,
        field: &str,
        asked: Option<u32>,
        default: u32,
        grant: &Constraints,
        ceiling: u32,
    ) -> Result<u32, Refused> {
        if asked == Some(0) {
            return Err(self.invalid(&format!("`{field}` must be at least 1")));
        }
        Ok(cap(asked, default, grant, ceiling))
    }

    pub fn ok(&self, payload: &Value, rows: Option<usize>, truncated: Option<bool>) -> Outcome {
        let rows = rows.map(|n| i64::try_from(n).unwrap_or(i64::MAX));
        let elapsed = Some(elapsed_ms_since(self.started));
        success_outcome(
            self.id.clone(),
            payload.to_string(),
            elapsed,
            rows,
            truncated,
        )
    }

    /// A change that went through, or, under `dry_run`, would have.
    pub fn changed(&self, payload: &Value, dry_run: bool) -> Outcome {
        let mut outcome = self.ok(payload, None, None);
        let state = if dry_run {
            outcome.code = OutcomeCode::DryRun;
            WriteState::NotApplied
        } else {
            WriteState::Applied
        };
        with_state(&mut outcome, state);
        outcome
    }
}

/// A grant's `statement_timeout_ms`, under the gateway's ceiling.
pub(super) fn budget(constraints: &Constraints) -> Duration {
    let budget_ms = effective_timeout_ms(constraints.statement_timeout_ms);
    Duration::from_millis(u64::from(budget_ms))
}

/// The smallest of what the caller asked for (or the default), what the grant
/// allows (`row_limit`) and the tool's own ceiling.
fn cap(asked: Option<u32>, default: u32, grant: &Constraints, ceiling: u32) -> u32 {
    asked
        .unwrap_or(default)
        .min(grant.row_limit.unwrap_or(ceiling))
        .min(ceiling)
}

/// Keep the leading items whose JSON fits [`RESULT_MAX_BYTES`]; whether any
/// were left out.
pub(super) fn fit(items: &mut Vec<Value>) -> bool {
    let mut room = RESULT_MAX_BYTES;
    let fitting = items
        .iter()
        .take_while(|item| {
            let size = item.to_string().len() + 1;
            let fits = size <= room;
            room = room.saturating_sub(size);
            fits
        })
        .count();
    let cut = fitting < items.len();
    items.truncate(fitting);
    cut
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn the_smallest_cap_wins() {
        let grant = |row_limit| Constraints {
            row_limit,
            ..Constraints::default()
        };
        assert_eq!(cap(None, 100, &grant(None), 500), 100);
        assert_eq!(cap(Some(9999), 100, &grant(None), 500), 500);
        assert_eq!(cap(Some(9999), 100, &grant(Some(7)), 500), 7);
        assert_eq!(cap(None, 100, &grant(Some(9999)), 500), 100);
    }

    #[test]
    fn a_result_keeps_the_items_that_fit() {
        let mut small = vec![json!("a"), json!("b")];
        assert!(!fit(&mut small) && small.len() == 2);
        let big = json!("x".repeat(RESULT_MAX_BYTES / 2));
        let mut items = vec![big.clone(), big.clone(), big];
        assert!(fit(&mut items));
        assert_eq!(items.len(), 1);
    }
}
