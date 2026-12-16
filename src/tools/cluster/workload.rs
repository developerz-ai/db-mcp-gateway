//! The workload kinds `rollout_status` and `k8s_restart` take, and the pods
//! that belong to one.

use serde::Deserialize;
use serde_json::Value;

use crate::exec::k8s::resource::namespaced_path;
use crate::exec::k8s::{ClusterClient, ClusterError};

use super::list::{SCAN_ITEMS, list};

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

/// How many pods that `workload`'s selector picks pass `test`. Those already
/// on their way out do not count. `None` when there are too many to look at.
pub(super) async fn count_pods(
    client: &ClusterClient,
    namespace: &str,
    workload: &Value,
    test: impl Fn(&Value) -> bool,
) -> Result<Option<usize>, ClusterError> {
    let path = namespaced_path("v1", namespace, "pods", None)?;
    let labels = label_selector(&workload["spec"]["selector"]).ok_or(ClusterError::Malformed)?;
    let selectors = [("labelSelector", Some(labels.as_str()))];
    let counts = |pod: Value| pod["metadata"]["deletionTimestamp"].is_null() && test(&pod);
    let listed = list(client, (&path, "Pod"), &selectors, None, SCAN_ITEMS, counts).await?;
    let passed = listed.items.into_iter().filter(|counts| *counts).count();
    Ok((!listed.more).then_some(passed))
}

/// An object's `selector` as the query parameter spells it. `None` for one
/// that is empty or not understood: either would pick pods of others.
fn label_selector(selector: &Value) -> Option<String> {
    let mut parts = Vec::new();
    for (label, value) in selector["matchLabels"].as_object().into_iter().flatten() {
        parts.push(format!("{label}={}", value.as_str()?));
    }
    for rule in selector["matchExpressions"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let label = rule["key"].as_str()?;
        let values = rule["values"].as_array().into_iter().flatten();
        let values = values.map(Value::as_str).collect::<Option<Vec<_>>>()?;
        parts.push(match rule["operator"].as_str()? {
            "In" => format!("{label} in ({})", values.join(",")),
            "NotIn" => format!("{label} notin ({})", values.join(",")),
            "Exists" => label.to_owned(),
            "DoesNotExist" => format!("!{label}"),
            _ => return None,
        });
    }
    (!parts.is_empty()).then(|| parts.join(","))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_selector_is_spelled_whole_or_not_at_all() {
        let rule = |op: &str| json!({ "key": "tier", "operator": op, "values": ["a", "b"] });
        let rules = json!([
            rule("In"),
            rule("NotIn"),
            rule("Exists"),
            rule("DoesNotExist")
        ]);
        let selector = json!({ "matchLabels": { "app": "web" }, "matchExpressions": rules });
        assert_eq!(
            label_selector(&selector).as_deref(),
            Some("app=web,tier in (a,b),tier notin (a,b),tier,!tier")
        );
        for unusable in [
            json!({}),
            Value::Null,
            json!({ "matchExpressions": [rule("Gt")] }),
        ] {
            assert_eq!(label_selector(&unusable), None);
        }
    }
}
