//! What may be shown of each kind: the fields named here, nothing else. A
//! field the API adds later, a field nobody thought of and every free text
//! (a message, a command, a path, an annotation's value) are absent because
//! they are not on the list.

/// The part of an object one shape keeps.
#[derive(Debug, Clone, Copy)]
pub enum Shape {
    /// A number, a boolean or a string; an object or a list here is dropped.
    Value,
    /// Text a Kubernetes component wrote (an event's message): shown with
    /// whatever reads as a credential masked (`crate::scrub`), then cut to this
    /// many bytes. Never for text a workload or a person writes.
    Masked(usize),
    /// Present or not, nothing of what it holds: `{}` (a volume or a probe of
    /// this type).
    Present,
    /// The key names of an object, sorted, under this name.
    Keys(&'static str),
    /// These fields of an object.
    Fields(&'static [(&'static str, Shape)]),
    /// Each item of a list.
    Each(&'static Shape),
    /// Each value of an object, under its own key (labels, quantities).
    Values(&'static Shape),
}

mod cluster;
mod network;
mod pod;

use Shape::{Each, Fields, Keys, Value as V, Values};
use cluster::{
    AUTOSCALER, CLAIM, DISRUPTION_BUDGET, EVENT, LIMIT_RANGE, NAMES_ONLY, NODE, NODE_METRICS,
    PHASE, POD_METRICS, QUOTA, REVISION, SERVICE_ACCOUNT, VOLUME_KIND,
};
use network::{ENDPOINTS, INGRESS, NETWORK_POLICY, SERVICE};
use pod::{CRONJOB, POD, WORKLOAD};

const VALUES: Shape = Values(&V);
const LIST: Shape = Each(&V);
const NAMED: Shape = Fields(&[("name", V)]);
const REF: Shape = Fields(&[("kind", V), ("name", V), ("namespace", V)]);

const METADATA: Shape = Fields(&[
    ("name", V),
    ("namespace", V),
    ("labels", VALUES),
    ("annotations", Keys("annotation_keys")),
    (
        "ownerReferences",
        Each(&Fields(&[
            ("apiVersion", V),
            ("kind", V),
            ("name", V),
            ("controller", V),
        ])),
    ),
    ("creationTimestamp", V),
    ("deletionTimestamp", V),
    ("generation", V),
]);

/// A Secret's or a ConfigMap's: a label could be a copy of a value.
const NAMES_METADATA: Shape = Fields(&[
    ("name", V),
    ("namespace", V),
    ("labels", Keys("label_keys")),
    ("annotations", Keys("annotation_keys")),
    ("creationTimestamp", V),
]);

const CONDITIONS: Shape = Each(&Fields(&[
    ("type", V),
    ("status", V),
    ("reason", V),
    ("lastTransitionTime", V),
]));

const SELECTOR: Shape = Fields(&[
    ("matchLabels", VALUES),
    (
        "matchExpressions",
        Each(&Fields(&[("key", V), ("operator", V), ("values", LIST)])),
    ),
]);

/// The shape of `kind`'s metadata and of its other fields; `None` for a kind
/// not shown.
pub fn of(kind: &str) -> Option<(Shape, &'static [(&'static str, Shape)])> {
    if matches!(kind, "Secret" | "ConfigMap") {
        return Some((NAMES_METADATA, NAMES_ONLY));
    }
    let fields = match kind {
        "Pod" => POD,
        "Service" => SERVICE,
        "Endpoints" => ENDPOINTS,
        "Event" => EVENT,
        "Node" => NODE,
        "Namespace" => &[("status", PHASE)],
        "PersistentVolumeClaim" => CLAIM,
        "PersistentVolume" => VOLUME_KIND,
        "ServiceAccount" => SERVICE_ACCOUNT,
        "ResourceQuota" => QUOTA,
        "LimitRange" => LIMIT_RANGE,
        "Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet" | "Job" => WORKLOAD,
        "CronJob" => CRONJOB,
        "HorizontalPodAutoscaler" => AUTOSCALER,
        "PodDisruptionBudget" => DISRUPTION_BUDGET,
        "Ingress" => INGRESS,
        "NetworkPolicy" => NETWORK_POLICY,
        "ControllerRevision" => REVISION,
        "PodMetrics" => POD_METRICS,
        "NodeMetrics" => NODE_METRICS,
        _ => return None,
    };
    Some((METADATA, fields))
}
