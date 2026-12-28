//! The kinds `k8s_get` serves, and API paths built from checked names only.

use super::ClusterError;
use super::name::{is_label, is_object_name};

/// One kind the gateway reads.
#[derive(Debug, PartialEq, Eq)]
pub struct Resource {
    pub plural: &'static str,
    pub kind: &'static str,
    version: &'static str,
    pub namespaced: bool,
}

const fn kind(plural: &'static str, kind: &'static str, version: &'static str) -> Resource {
    Resource {
        plural,
        kind,
        version,
        namespaced: true,
    }
}

const fn cluster_kind(plural: &'static str, name: &'static str) -> Resource {
    Resource {
        namespaced: false,
        ..kind(plural, name, "v1")
    }
}

pub const PODS: Resource = kind("pods", "Pod", "v1");
pub const DEPLOYMENTS: Resource = kind("deployments", "Deployment", "apps/v1");

/// Closed: each has a shape (`shape::of`) naming the fields shown, which the
/// Kubernetes API itself defines. Nobody can say that of a custom resource.
pub const SERVED: [Resource; 24] = [
    PODS,
    kind("services", "Service", "v1"),
    kind("endpoints", "Endpoints", "v1"),
    kind("configmaps", "ConfigMap", "v1"),
    kind("secrets", "Secret", "v1"),
    kind("events", "Event", "v1"),
    cluster_kind("nodes", "Node"),
    cluster_kind("namespaces", "Namespace"),
    kind("persistentvolumeclaims", "PersistentVolumeClaim", "v1"),
    cluster_kind("persistentvolumes", "PersistentVolume"),
    kind("serviceaccounts", "ServiceAccount", "v1"),
    kind("resourcequotas", "ResourceQuota", "v1"),
    kind("limitranges", "LimitRange", "v1"),
    DEPLOYMENTS,
    kind("statefulsets", "StatefulSet", "apps/v1"),
    kind("daemonsets", "DaemonSet", "apps/v1"),
    kind("replicasets", "ReplicaSet", "apps/v1"),
    kind("controllerrevisions", "ControllerRevision", "apps/v1"),
    kind("jobs", "Job", "batch/v1"),
    kind("cronjobs", "CronJob", "batch/v1"),
    kind(
        "horizontalpodautoscalers",
        "HorizontalPodAutoscaler",
        "autoscaling/v2",
    ),
    kind("poddisruptionbudgets", "PodDisruptionBudget", "policy/v1"),
    kind("ingresses", "Ingress", "networking.k8s.io/v1"),
    kind("networkpolicies", "NetworkPolicy", "networking.k8s.io/v1"),
];

impl Resource {
    /// By its plural (`pods`), or by its kind in any case (`Pod`, `pod`),
    /// which no other kind served shares.
    pub fn served(name: &str) -> Option<&'static Self> {
        SERVED
            .iter()
            .find(|served| served.plural == name || served.kind.eq_ignore_ascii_case(name))
    }

    pub fn path(
        &self,
        namespace: Option<&str>,
        name: Option<&str>,
    ) -> Result<String, ClusterError> {
        object_path(self.version, namespace, self.plural, name)
    }
}

/// `/api/v1` or `/apis/<group>/<version>`, then
/// `[/namespaces/<ns>]/<plural>[/<name>]`. `version` and `plural` are the
/// gateway's own words; the caller's two are checked here, so no tool can
/// forget to.
pub fn object_path(
    version: &'static str,
    namespace: Option<&str>,
    plural: &'static str,
    name: Option<&str>,
) -> Result<String, ClusterError> {
    let root = if version.contains('/') { "apis" } else { "api" };
    let mut path = format!("/{root}/{version}");
    if let Some(namespace) = namespace {
        if !is_label(namespace) {
            return Err(ClusterError::Invalid);
        }
        path.push_str("/namespaces/");
        path.push_str(namespace);
    }
    path.push('/');
    path.push_str(plural);
    if let Some(name) = name {
        if !is_object_name(name) {
            return Err(ClusterError::Invalid);
        }
        path.push('/');
        path.push_str(name);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_hold_checked_names_only() {
        assert_eq!(
            object_path("v1", Some("web"), "pods", Some("a-1")).as_deref(),
            Ok("/api/v1/namespaces/web/pods/a-1")
        );
        let jobs = Resource::served("jobs").unwrap().path(None, None);
        assert_eq!(jobs.as_deref(), Ok("/apis/batch/v1/jobs"));
        for (namespace, name) in [
            ("web/secrets", "a"),
            ("..", "a"),
            ("*", "a"),
            ("web", "../../other"),
            ("web", "a?watch=1"),
            ("web", ""),
        ] {
            assert_eq!(
                object_path("v1", Some(namespace), "pods", Some(name)),
                Err(ClusterError::Invalid),
                "{namespace} {name}"
            );
        }
    }

    #[test]
    fn a_kind_is_known_by_its_plural_and_by_its_own_name() {
        for name in ["networkpolicies", "NetworkPolicy", "networkpolicy"] {
            let found = Resource::served(name).map(|resource| resource.plural);
            assert_eq!(found, Some("networkpolicies"), "{name}");
        }
        for name in ["", "po", "Pods", "pods/log", "pod ", "widgets"] {
            assert_eq!(Resource::served(name), None, "{name:?}");
        }
        let names: std::collections::BTreeSet<_> = SERVED
            .iter()
            .flat_map(|r| [r.plural.to_owned(), r.kind.to_ascii_lowercase()])
            .collect();
        // `Endpoints` is its own plural.
        assert_eq!(names.len(), 2 * SERVED.len() - 1);
    }
}
