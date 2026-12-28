//! MCP protocol constants and the typed payloads the gateway returns.
//!
//! Wire transport is Streamable HTTP — see website/docs/initial-idea/02-architecture.md.

use std::sync::LazyLock;

use serde::Serialize;
use serde_json::Value;

pub use super::tool_list::{ListedTool, ReasonRule, ToolsListView};

/// MCP protocol revision this gateway speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// Advertised server identity (no host/credential info — that never leaves here).
pub const SERVER_NAME: &str = "db-mcp-gateway";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Logical names of the MCP tools the gateway exposes. The string values are
/// the protocol-level tool names agents pass to `tools/call`.
pub const LIST_SERVERS_TOOL: &str = "list_servers";
pub const LIST_DATABASES_TOOL: &str = "list_databases";
pub const DESCRIBE_SCHEMA_TOOL: &str = "describe_schema";
pub const SAMPLE_TABLE_TOOL: &str = "sample_table";
pub const EXPLAIN_TOOL: &str = "explain";
pub const RUN_QUERY_TOOL: &str = "run_query";
pub const ADVANCE_FENCE_TOOL: &str = "advance_fence";
pub const GET_QUERY_HISTORY_TOOL: &str = "get_query_history";
pub const TABLE_STATS_TOOL: &str = "table_stats";
pub const DB_ACTIVITY_TOOL: &str = "db_activity";
pub const CANCEL_QUERY_TOOL: &str = "cancel_query";
pub const WHOAMI_TOOL: &str = "whoami";

/// The cluster and minting tools (spec 15), advertised only to a caller whose
/// grants unlock them.
pub const K8S_GET_TOOL: &str = "k8s_get";
pub const K8S_LOGS_TOOL: &str = "k8s_logs";
pub const K8S_EVENTS_TOOL: &str = "k8s_events";
pub const K8S_TOP_TOOL: &str = "k8s_top";
pub const ROLLOUT_STATUS_TOOL: &str = "rollout_status";
pub const LOGS_QUERY_TOOL: &str = "logs_query";
pub const METRICS_QUERY_TOOL: &str = "metrics_query";
pub const JOB_RUN_TOOL: &str = "job_run";
pub const K8S_RESTART_TOOL: &str = "k8s_restart";
pub const MINT_KUBE_TOKEN_TOOL: &str = "mint_kube_token";
pub const MINT_SECRET_TOOL: &str = "mint_secret";

/// Response to `initialize` — the MCP handshake greeting.
#[derive(Debug, Serialize)]
pub struct InitializeResult {
    #[serde(rename = "protocolVersion")]
    pub protocol_version: &'static str,
    pub capabilities: ServerCapabilities,
    #[serde(rename = "serverInfo")]
    pub server_info: ServerInfo,
    /// How to use the tools: the agent's system-prompt hint (MCP
    /// `InitializeResult.instructions`).
    pub instructions: &'static str,
}

/// The `initialize` instructions (built in `super::instructions`), rendered
/// once from the gateway's real limits.
pub static INSTRUCTIONS: LazyLock<String> = LazyLock::new(super::instructions::build);

impl InitializeResult {
    pub fn new() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            capabilities: ServerCapabilities {
                tools: ToolsCapability {},
            },
            server_info: ServerInfo {
                name: SERVER_NAME,
                version: SERVER_VERSION,
            },
            instructions: INSTRUCTIONS.as_str(),
        }
    }
}

impl Default for InitializeResult {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Serialize)]
pub struct ServerCapabilities {
    pub tools: ToolsCapability,
}

/// Empty for now; serializes to `{}` to signal "tools are supported".
#[derive(Debug, Serialize)]
pub struct ToolsCapability {}

#[derive(Debug, Serialize)]
pub struct ServerInfo {
    pub name: &'static str,
    pub version: &'static str,
}

/// Result for methods that return an empty object (e.g. `ping`).
#[derive(Debug, Serialize)]
pub struct EmptyResult {}

/// A tool the gateway knows. It goes out as a [`ListedTool`].
#[derive(Debug)]
pub struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
    pub meta: Option<ToolMeta>,
}

/// Vendor keys on a tool entry; a client that does not know one ignores it.
#[derive(Debug, Serialize)]
pub struct ToolMeta {
    /// Claude Code hands the model a file reference in place of a result over
    /// 50,000 characters, unless the tool declares a higher bound (at most
    /// 500,000).
    #[serde(rename = "anthropic/maxResultSizeChars")]
    pub max_result_size_chars: u32,
}

/// MCP tool hints. Untrusted by clients, so they only describe what the
/// gateway already enforces; every target here is a configured database, so
/// none is open-world.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    read_only_hint: bool,
    /// Meaningful only when `read_only_hint` is false (MCP 2025-06-18).
    #[serde(skip_serializing_if = "Option::is_none")]
    destructive_hint: Option<bool>,
    /// Set where a repeat of the very same call changes nothing further, so a
    /// client may resend it after a dropped connection.
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotent_hint: Option<bool>,
    open_world_hint: bool,
}

impl ToolAnnotations {
    /// The tool never changes anything in a target or the gateway.
    pub const fn read_only() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: None,
            idempotent_hint: None,
            open_world_hint: false,
        }
    }

    /// The tool can change state; `destructive` when that change can delete
    /// or overwrite data.
    pub const fn mutating(destructive: bool) -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: Some(destructive),
            idempotent_hint: None,
            open_world_hint: false,
        }
    }

    pub const fn idempotent(self) -> Self {
        Self {
            idempotent_hint: Some(true),
            ..self
        }
    }
}

#[derive(Debug)]
pub struct ToolsListResult {
    pub tools: Vec<Tool>,
}

/// The `tools/list` payload (built in `super::tool_list`) of every caller but
/// one that certainly cannot write. Static, so its JSON schemas are built
/// once per process rather than on every call.
pub static TOOLS_LIST: LazyLock<ToolsListResult> = LazyLock::new(ToolsListResult::build);

/// [`TOOLS_LIST`] for a caller that certainly cannot write to any configured
/// database: the same tools, the query ones annotated read-only.
/// `crate::tools::advertised` picks between the two.
pub static READ_ONLY_TOOLS_LIST: LazyLock<ToolsListResult> =
    LazyLock::new(ToolsListResult::build_read_only);

/// Every tool a `cluster_read`, `cluster_act` or `mint` grant can add to a
/// caller's `tools/list`.
pub static CLUSTER_TOOLS_LIST: LazyLock<ToolsListResult> =
    LazyLock::new(ToolsListResult::build_cluster);

/// [`CLUSTER_TOOLS_LIST`] for a caller whose `cluster_read` grants all name
/// namespaces: the read tools require a `namespace`, as every call without one
/// is refused.
pub static NAMESPACED_CLUSTER_TOOLS_LIST: LazyLock<ToolsListResult> =
    LazyLock::new(ToolsListResult::build_namespaced_cluster);

#[derive(Debug, Serialize)]
pub struct CallToolResult {
    pub content: Vec<TextContent>,
    #[serde(rename = "isError")]
    pub is_error: bool,
}

impl CallToolResult {
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            content: vec![TextContent::new(text)],
            is_error: false,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TextContent {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub text: String,
}

impl TextContent {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            kind: "text",
            text: text.into(),
        }
    }
}
