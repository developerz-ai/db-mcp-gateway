//! What every cluster tool shares: the audited dispatch, the intent row before
//! the cluster is asked, the caps, and the finished answer.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::authz::CLUSTER_WIDE_TARGET;
use crate::config::{Constraints, KubernetesTarget};
use crate::exec::Access;
use crate::exec::adapter::effective_timeout_ms;
use crate::exec::k8s::ClusterClient;
use crate::exec::k8s::name::is_label;
use crate::mcp::jsonrpc::Response;
use crate::tools::audit_dispatch::{
    AuditHeader, Outcome, OutcomeCode, WriteState, elapsed_ms_since, invalid_arguments,
    run_with_grants, success_outcome, written_outcome,
};
use crate::tools::target::record_authorized_intent_on;
use crate::tools::{DATA_NOTICE, ToolCtx};

use super::failure::with_state;
use super::grant::Cluster;

/// Most bytes of JSON one cluster answer returns.
pub(super) const RESULT_MAX_BYTES: usize = 1024 * 1024;

/// A finished refusal. Boxed: `Outcome` is large, and this is the cold path.
pub(super) type Refused = Box<Outcome>;
pub(super) type Answer = Result<Outcome, Refused>;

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

impl Call<'_> {
    /// Commit the intent row. On `Err` the cluster MUST NOT be called.
    pub async fn intent(&self, cluster: &Cluster<'_>, access: Access) -> Result<(), Refused> {
        let scope = self.header.database.unwrap_or(CLUSTER_WIDE_TARGET);
        let written = record_authorized_intent_on(
            self.ctx,
            &self.header,
            cluster.server,
            scope,
            access,
            None,
            Some(cluster.authorization.clone()),
        )
        .await;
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
        self.intent(cluster, access).await?;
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

    pub fn check_namespace(&self, namespace: Option<&str>) -> Result<(), Refused> {
        match namespace {
            Some(name) if !is_label(name) => {
                Err(self.invalid("`namespace` takes the name of one namespace, e.g. \"web\""))
            }
            _ => Ok(()),
        }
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

    /// [`Self::ok`] for `rows` of what somebody in the cluster wrote (a log
    /// line, a name, a label), marked as data where there are any.
    pub fn content(&self, mut payload: Value, rows: usize, truncated: bool) -> Outcome {
        if rows > 0 {
            payload["data_notice"] = DATA_NOTICE.into();
        }
        self.ok(&payload, Some(rows), Some(truncated))
    }

    /// A change that went through, or, under `dry_run`, would have.
    pub fn changed(&self, payload: &Value, dry_run: bool) -> Outcome {
        let elapsed = Some(elapsed_ms_since(self.started));
        let text = payload.to_string();
        let mut outcome = written_outcome(self.id.clone(), text, elapsed, None, None);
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
pub(super) fn cap(asked: Option<u32>, default: u32, grant: &Constraints, ceiling: u32) -> u32 {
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
