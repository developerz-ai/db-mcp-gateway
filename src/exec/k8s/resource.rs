//! Which object a caller means: discovery says whether a resource exists and
//! whether it belongs to a namespace, and the path is built from that answer
//! and checked names.

use serde_json::Value;

use super::name::{ApiVersion, is_label, is_object_name};
use super::{ClusterClient, ClusterError};

/// A resource as the API server's own discovery describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    version: ApiVersion,
    plural: String,
    pub kind: String,
    pub namespaced: bool,
}

/// The versions a caller may leave out, for the resources an incident starts
/// with. Anything else names its `api_version`.
const WELL_KNOWN: [(&str, &[&str]); 5] = [
    (
        "apps/v1",
        &["deployments", "statefulsets", "daemonsets", "replicasets"],
    ),
    ("batch/v1", &["jobs", "cronjobs"]),
    ("networking.k8s.io/v1", &["ingresses", "networkpolicies"]),
    ("autoscaling/v2", &["horizontalpodautoscalers"]),
    ("policy/v1", &["poddisruptionbudgets"]),
];

/// The API version of `plural` when the caller gives none: the core group
/// unless it is listed above.
pub fn default_version(plural: &str) -> &'static str {
    WELL_KNOWN
        .iter()
        .find(|(_, plurals)| plurals.contains(&plural))
        .map_or("v1", |(version, _)| version)
}

impl Resource {
    /// Look `plural` up in the group's discovery document. `NotFound` when the
    /// cluster serves no such resource; a subresource (`pods/log`) is never
    /// matched, because `plural` cannot hold a `/`.
    pub async fn discover(
        client: &ClusterClient,
        version: ApiVersion,
        plural: &str,
    ) -> Result<Self, ClusterError> {
        let document = client.get(&version.path(), &[]).await?;
        let found = document["resources"]
            .as_array()
            .and_then(|all| all.iter().find(|r| r["name"] == plural))
            .ok_or(ClusterError::NotFound)?;
        let (Some(kind), Some(namespaced)) =
            (found["kind"].as_str(), found["namespaced"].as_bool())
        else {
            return Err(ClusterError::Malformed);
        };
        Ok(Self {
            version,
            plural: plural.to_owned(),
            // Whatever an aggregated API calls it, a resource named `secrets`
            // is treated as one.
            kind: if plural == "secrets" { "Secret" } else { kind }.to_owned(),
            namespaced,
        })
    }

    pub fn path(
        &self,
        namespace: Option<&str>,
        name: Option<&str>,
    ) -> Result<String, ClusterError> {
        object_path(&self.version, namespace, &self.plural, name)
    }
}

/// `<version>[/namespaces/<ns>]/<plural>[/<name>]`. Every part is checked
/// here once more, so no caller can forget to.
pub fn object_path(
    version: &ApiVersion,
    namespace: Option<&str>,
    plural: &str,
    name: Option<&str>,
) -> Result<String, ClusterError> {
    let mut path = version.path();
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

/// The path of one object in a namespace, for the tools that know their kind.
pub fn namespaced_path(
    version: &str,
    namespace: &str,
    plural: &str,
    name: Option<&str>,
) -> Result<String, ClusterError> {
    let version = ApiVersion::parse(version).ok_or(ClusterError::Invalid)?;
    object_path(&version, Some(namespace), plural, name)
}

/// PersistentVolumeClaims that go with a pod of this spec: an `ephemeral`
/// volume's claim is owned by its pod and deleted with it.
pub fn has_pod_owned_claims(pod_spec: &Value) -> bool {
    pod_spec["volumes"]
        .as_array()
        .is_some_and(|volumes| volumes.iter().any(|v| !v["ephemeral"].is_null()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_hold_checked_names_only() {
        assert_eq!(
            namespaced_path("v1", "web", "pods", Some("a-1")).as_deref(),
            Ok("/api/v1/namespaces/web/pods/a-1")
        );
        for (namespace, name) in [
            ("web/secrets", "a"),
            ("..", "a"),
            ("*", "a"),
            ("web", "../../other"),
            ("web", "a?watch=1"),
            ("web", ""),
        ] {
            assert_eq!(
                namespaced_path("v1", namespace, "pods", Some(name)),
                Err(ClusterError::Invalid),
                "{namespace} {name}"
            );
        }
    }

    #[test]
    fn an_ephemeral_volume_owns_a_claim() {
        let with = serde_json::json!({ "volumes": [{ "name": "a" }, { "ephemeral": {} }] });
        assert!(has_pod_owned_claims(&with));
        let without = serde_json::json!({ "volumes": [{ "persistentVolumeClaim": {} }] });
        assert!(!has_pod_owned_claims(&without));
        assert!(!has_pod_owned_claims(&Value::Null));
    }
}
