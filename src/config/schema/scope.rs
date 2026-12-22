//! `grants[].scope:`: how far a `cluster_read`, `cluster_act` or `mint`
//! grant reaches. Required on those three, refused on every other action.

use serde::{Deserialize, Serialize};

/// The target name an evaluation asks for when the object belongs to no
/// namespace, or the question spans all of them. Only `cluster_wide` covers
/// it; no namespace can be called this.
pub const CLUSTER_WIDE_TARGET: &str = "*";

/// Exactly one shape per grant, so a grant is never capped and uncapped at
/// once: `cluster_wide` or `{ namespaces: [..] }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantScope {
    /// Every namespace, and the objects that belong to none.
    ClusterWide,
    /// These namespaces only: no cluster-scoped object, no other namespace.
    Namespaces(Vec<String>),
}

impl GrantScope {
    /// Whether the scope reaches `namespace` ([`CLUSTER_WIDE_TARGET`] for a
    /// cluster-scoped question). A list never covers that target, whatever it
    /// holds.
    pub fn covers_namespace(&self, namespace: &str) -> bool {
        match self {
            Self::ClusterWide => true,
            Self::Namespaces(names) => {
                namespace != CLUSTER_WIDE_TARGET && names.iter().any(|name| name == namespace)
            }
        }
    }

    /// Whether any target at all is covered. Boot refuses a list for which
    /// this is false.
    pub fn reaches_something(&self) -> bool {
        match self {
            Self::ClusterWide => true,
            Self::Namespaces(names) => names.iter().any(|name| self.covers_namespace(name)),
        }
    }
}
