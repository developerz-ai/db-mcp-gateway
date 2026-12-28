//! The advertised `tools/list`: one name, title, description, input schema
//! and annotations per tool `crate::tools::dispatch_call` routes, in the
//! order an agent uses them. Wire contract:
//! website/docs/initial-idea/03-mcp-tools.md.

mod catalog;
mod cluster;
mod cluster_act;
mod listed;
mod query;

pub use listed::{ListedTool, ReasonRule, ToolsListView};

use serde_json::{Value, json};

use super::protocol::{EXPLAIN_TOOL, RUN_QUERY_TOOL, ToolAnnotations, ToolsListResult};

/// `listed` puts what a caller's grants say in its place, where that is known.
const REASON_DESCRIPTION: &str = "Why you call; required when the grant sets require_reason.";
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

    pub(super) fn build_cluster() -> Self {
        let mut tools = cluster::tools();
        tools.extend(cluster_act::tools());
        Self { tools }
    }

    /// [`Self::build_cluster`] for a caller whose `cluster_read` grants all
    /// name namespaces.
    pub(super) fn build_namespaced_cluster() -> Self {
        let mut list = Self::build_cluster();
        for tool in &mut list.tools {
            require_namespace(&mut tool.input_schema);
        }
        list
    }

    /// [`Self::build`] for a caller that certainly cannot write. Derived from
    /// the same entries, so nothing but the hints differs.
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

/// `schema` for a caller whose `cluster_read` grants all name namespaces. No
/// such grant answers a call without a `namespace`, nor a free `query`.
fn require_namespace(schema: &mut Value) {
    let Some(fields) = schema.as_object_mut() else {
        return;
    };
    // `cluster::either_mode`: what the mode that is left needs, it always needs.
    fields.shift_remove("if");
    fields.shift_remove("then");
    let needed = match fields.shift_remove("else") {
        Some(mut parts) => parts["required"].take(),
        None => json!(["namespace"]),
    };
    if let Some(properties) = fields.get_mut("properties").and_then(Value::as_object_mut) {
        properties.shift_remove("query");
        if let Some(namespace) = properties.get_mut("namespace") {
            namespace["description"] = cluster::NAMESPACE.into();
        }
    }
    let required = fields.get_mut("required").and_then(Value::as_array_mut);
    if let (Some(required), Value::Array(needed)) = (required, needed) {
        for name in needed {
            if !required.contains(&name) {
                required.push(name);
            }
        }
    }
}

#[cfg(test)]
mod tests;
