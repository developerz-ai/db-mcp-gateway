//! The workload kinds `rollout_status`, `k8s_restart` and `k8s_scale` take.

use serde::Deserialize;

use crate::exec::k8s::ClusterError;
use crate::exec::k8s::resource::namespaced_path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Workload {
    Deployment,
    StatefulSet,
    DaemonSet,
}

impl Workload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Deployment => "deployment",
            Self::StatefulSet => "statefulset",
            Self::DaemonSet => "daemonset",
        }
    }

    pub fn path(self, namespace: &str, name: &str) -> Result<String, ClusterError> {
        let plural = match self {
            Self::Deployment => "deployments",
            Self::StatefulSet => "statefulsets",
            Self::DaemonSet => "daemonsets",
        };
        namespaced_path("apps/v1", namespace, plural, Some(name))
    }
}
