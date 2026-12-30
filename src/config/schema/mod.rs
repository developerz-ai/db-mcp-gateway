//! YAML schema for `servers:` and `permissions:`.
//!
//! `Deserialize`-only by design. A `Server` or `Database` carries a `Password`
//! reference; serializing one to a client response would risk leaking it. All
//! client-facing views are separate, credential-free types (see
//! `tools::list_servers::SafeServerView`).
//!
//! Issue #16 will extend this with the full `gateway:` / `auth:` / `logging:`
//! sections and a richer validator. For #3 we only model what `list_servers`
//! needs plus the authz inputs.

use std::path::PathBuf;

use serde::Deserialize;

use super::secret::Password;

mod database;
mod kubernetes;
#[cfg(test)]
mod o13_tests;
mod permission;
mod profiles;
mod reason_pattern;
mod scope;
mod service_account;
mod target;

pub(super) use kubernetes::CA_MAX_BYTES;
pub use kubernetes::{ClusterSelector, CronJobRef, KubernetesTarget, ServiceAccountRef};
pub use scope::{CLUSTER_WIDE_TARGET, GrantScope};
pub(crate) use service_account::{ServiceAccountSpec, is_service_name};

pub(crate) use permission::{EXPIRY_FORMAT, PermissionSpec};
pub use permission::{Grant, Permission, Subject};
pub use profiles::{ConstraintProfiles, apply_constraint_profile};
pub(crate) use reason_pattern::REASON_PATTERN_INVALID;
pub use reason_pattern::{REASON_PATTERN_MAX_BYTES, ReasonPattern, ReasonPatterns};
pub(crate) use target::ServerSpec;
pub use target::{Database, Server, ServerKind, Tls};

/// A headless (non-interactive) caller: a named service identity carrying
/// static bearer tokens, one permissions group, and nothing else. Design:
/// website/docs/initial-idea/14-service-tokens.md.
///
/// Tokens are secret references — never inline literals in production —
/// resolved once at boot into `auth::ServiceTokenStore`. There is no in-band
/// mint/revoke API: issuance and revocation are GitOps edits to this list
/// plus a secret-store update, so every change is reviewed by PR.
#[derive(Debug, Clone)]
pub struct ServiceAccount {
    /// Stable service identity (`ci-bot`). Becomes the audit identity
    /// `service:<name>`; charset/length rules are enforced at boot so audit
    /// fields stay clean and unambiguous.
    pub name: String,
    /// The single permissions group this token acts as. Must be declared in
    /// `permissions:` (an empty-grants block is the way to recognize a group
    /// that grants nothing) and must never be the admin group — both checked
    /// at boot, which is what keeps service tokens off the `/admin/*` surface
    /// without touching the admin middleware.
    pub group: String,
    /// Every token that authenticates as this account, never empty: YAML
    /// `token:` (one) or `tokens:` (several, for same-name rotation). Each is
    /// a `${ENV:…}` / `${FILE:…}` reference (inline literal tolerated for
    /// dev/test, same rule as `Database.password`).
    pub tokens: Vec<Password>,
    /// In-flight request cap for this identity, replacing the gateway-wide
    /// per-identity cap (`MAX_CONCURRENT_PER_IDENTITY`, default 16) so a fleet
    /// of agents behind one token is not throttled as one user. The global
    /// cap still applies. Absent → the per-identity default.
    pub max_concurrent_requests: Option<u32>,
    /// Reject calls that do not carry the upstream attribution headers
    /// (`x-dbmcp-run-id`, `x-dbmcp-on-behalf-of`). The headers are claimed by
    /// the caller, never verified, and never used for authz.
    pub require_upstream: bool,
}

/// Constraints from spec 06. All fields optional — the *absence* of a value
/// means "no constraint from this grant". Merging logic lives in
/// `authz::Constraints` because the spec is clearest about merge in that
/// context (most-restrictive-wins).
#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Constraints {
    #[serde(default)]
    pub require_reason: bool,
    #[serde(default, rename = "reason_pattern")]
    pub reason_patterns: ReasonPatterns,
    /// Cap on rows returned to the agent (gateway truncates beyond this).
    #[serde(default)]
    pub row_limit: Option<u32>,
    /// Postgres-side `statement_timeout` for queries executed under this grant.
    #[serde(default)]
    pub statement_timeout_ms: Option<u32>,
}

impl Constraints {
    pub fn requires_reason(&self) -> bool {
        self.require_reason || !self.reason_patterns.as_slice().is_empty()
    }
}

/// Hierarchical: `query_write` implies `query_read` implies `schema_read`.
/// `cluster_read`, `cluster_act` and `mint` stand apart: none implies another,
/// and no wildcard covers them ([`Action::is_named_only`]).
/// See `Action::includes` and website/docs/initial-idea/06-permissions.md.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    SchemaRead,
    QueryRead,
    QueryWrite,
    HistoryRead,
    ClusterRead,
    ClusterAct,
    Mint,
}

impl Action {
    /// The YAML / wire spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SchemaRead => "schema_read",
            Self::QueryRead => "query_read",
            Self::QueryWrite => "query_write",
            Self::HistoryRead => "history_read",
            Self::ClusterRead => "cluster_read",
            Self::ClusterAct => "cluster_act",
            Self::Mint => "mint",
        }
    }

    /// Actions a grant must name together with its server and scope: a
    /// wildcard server or database never covers them.
    pub fn is_named_only(self) -> bool {
        matches!(self, Self::ClusterRead | Self::ClusterAct | Self::Mint)
    }

    /// Does a grant of `self` cover a request for `requested`?
    pub fn includes(self, requested: Action) -> bool {
        use Action::*;
        match (self, requested) {
            (QueryWrite, _) => matches!(requested, QueryWrite | QueryRead | SchemaRead),
            (QueryRead, QueryRead | SchemaRead) => true,
            (SchemaRead, SchemaRead) => true,
            (HistoryRead, HistoryRead) => true,
            (ClusterRead, ClusterRead) | (ClusterAct, ClusterAct) | (Mint, Mint) => true,
            _ => false,
        }
    }
}

/// `logging:` block (spec 07 §Storage). Only `stream` exists today —
/// `hot_retention_days` stays env-driven (`AUDIT_RETENTION_DAYS`) until #16
/// folds retention into YAML, and `archive` isn't implemented yet (#218
/// tracks it). Absent `logging:` in YAML is identical to an empty one: no
/// stream sinks, which is the pre-#218 behavior.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoggingBlock {
    #[serde(default)]
    pub stream: Vec<StreamSinkConfig>,
}

/// One configured stream sink (spec 07 §Storage "Stream" tier). Fire-and-
/// forget export of every audit row, independent of and additional to the
/// mandatory hot-tier Postgres write — a sink outage must never fail an
/// agent's request. `stdout` and `syslog` are shipped; `otlp` is tracked in
/// #218.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum StreamSinkConfig {
    /// Emit the full audit row as a structured `tracing` event (target
    /// `audit_stream`) so it rides the gateway's existing JSON-per-line
    /// stdout log — no new transport, just a distinct, filterable target
    /// operators can route to Splunk/Datadog alongside application logs.
    Stdout,
    /// Send an RFC 5424 message to a syslog receiver. `host`/`port` mirror
    /// `Server`'s shape rather than a combined `"host:port"` string —
    /// consistent with the rest of this schema, and it sidesteps parsing a
    /// address format at deserialize time.
    Syslog {
        host: String,
        port: u16,
        /// Absent → UDP, the pre-TLS behaviour.
        #[serde(default)]
        transport: SyslogTransportKind,
        /// CA bundle (PEM) the receiver's certificate must chain to. Required
        /// with `transport: tls`, rejected otherwise — checked at boot.
        #[serde(default)]
        ca_file: Option<PathBuf>,
    },
}

/// Wire transport of a syslog stream sink.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogTransportKind {
    #[default]
    Udp,
    Tcp,
    /// TCP + TLS, trusting only `ca_file`.
    Tls,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_implication_matches_spec() {
        assert!(Action::QueryWrite.includes(Action::QueryRead));
        assert!(Action::QueryWrite.includes(Action::SchemaRead));
        assert!(Action::QueryRead.includes(Action::SchemaRead));
        assert!(!Action::SchemaRead.includes(Action::QueryRead));
        assert!(!Action::QueryRead.includes(Action::QueryWrite));
        // History is its own track.
        assert!(Action::HistoryRead.includes(Action::HistoryRead));
        assert!(!Action::QueryWrite.includes(Action::HistoryRead));
        assert!(!Action::HistoryRead.includes(Action::SchemaRead));
    }

    /// The three cluster actions neither grant nor are granted by anything
    /// else, each other included.
    #[test]
    fn named_only_actions_include_only_themselves() {
        use Action::*;
        let all = [
            SchemaRead,
            QueryRead,
            QueryWrite,
            HistoryRead,
            ClusterRead,
            ClusterAct,
            Mint,
        ];
        for held in all {
            for asked in all {
                if held.is_named_only() || asked.is_named_only() {
                    assert_eq!(held.includes(asked), held == asked, "{held:?} {asked:?}");
                }
            }
        }
    }
}
