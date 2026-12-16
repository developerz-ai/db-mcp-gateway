//! The advertised `tools/list`: one name, title, description, input schema
//! and annotations per tool `crate::tools::dispatch_call` routes, in the
//! order an agent uses them. Wire contract:
//! website/docs/initial-idea/03-mcp-tools.md.

mod catalog;
mod cluster;
mod cluster_act;
mod mint;
mod query;

use super::protocol::{EXPLAIN_TOOL, RUN_QUERY_TOOL, ToolAnnotations, ToolsListResult};

const REASON_DESCRIPTION: &str =
    "Why you are making this call; required when the grant sets require_reason.";
/// `db_activity` and `cancel_query`.
const RUN_SCOPED_DESCRIPTION: &str = "Service accounts only: true refuses the call \
                                      (invalid_arguments) unless it carries x-dbmcp-run-id, so \
                                      it covers that run's statements only. The run id is \
                                      unverified: a filter, not isolation.";

/// The tools whose mutating hint rests on a `query_write` grant alone.
/// Without one the gateway runs their statements, `analyze: true` included,
/// as the read role in a read-only transaction (Mongo and Redis: read
/// commands only). `cancel_query` and `advance_fence` change state whoever
/// calls them.
const READS_WITHOUT_WRITE_GRANT: [&str; 2] = [EXPLAIN_TOOL, RUN_QUERY_TOOL];

impl ToolsListResult {
    pub(super) fn build() -> Self {
        Self {
            tools: vec![
                catalog::list_servers(),
                catalog::list_databases(),
                catalog::describe_schema(),
                query::sample_table(),
                query::explain(),
                query::run_query(),
                query::advance_fence(),
                catalog::get_query_history(),
                catalog::table_stats(),
                catalog::db_activity(),
                query::cancel_query(),
                catalog::whoami(),
            ],
        }
    }

    pub(super) fn build_cluster_read() -> Self {
        Self {
            tools: cluster::tools(),
        }
    }

    pub(super) fn build_cluster_act() -> Self {
        Self {
            tools: cluster_act::tools(),
        }
    }

    pub(super) fn build_mint() -> Self {
        Self {
            tools: mint::tools(),
        }
    }

    /// [`Self::build`] for a service account that cannot write. Derived from the same
    /// entries, so only the hints can ever differ between callers.
    pub(super) fn build_read_only() -> Self {
        let mut list = Self::build();
        for tool in &mut list.tools {
            if READS_WITHOUT_WRITE_GRANT.contains(&tool.name) {
                tool.annotations = ToolAnnotations::read_only();
            }
        }
        list
    }
}

#[cfg(test)]
mod tests;
