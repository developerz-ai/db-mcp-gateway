//! The rest of the kinds served.

use super::Shape::{self, Each, Fields, Keys, OneOf, Value as V};
use super::{CONDITIONS, LIST, NAMED, REF, SELECTOR, VALUES};

/// Key names only: no value, and nothing that could be a copy of one.
/// The types Kubernetes itself defines. Any other is somebody's own word,
/// and could be anything.
const SECRET_TYPES: &[&str] = &[
    "Opaque",
    "kubernetes.io/service-account-token",
    "kubernetes.io/dockercfg",
    "kubernetes.io/dockerconfigjson",
    "kubernetes.io/basic-auth",
    "kubernetes.io/ssh-auth",
    "kubernetes.io/tls",
    "bootstrap.kubernetes.io/token",
];

pub(super) const NAMES_ONLY: &[(&str, Shape)] = &[
    ("type", OneOf(SECRET_TYPES)),
    ("immutable", V),
    ("data", Keys("data_keys")),
    ("binaryData", Keys("binary_data_keys")),
];

/// Type, reason and object, never the message: a kubelet's can quote what a
/// probe printed.
pub(super) const EVENT: &[(&str, Shape)] = &[
    ("type", V),
    ("reason", V),
    ("involvedObject", REF),
    ("source", Fields(&[("component", V)])),
    ("reportingController", V),
    ("count", V),
    ("firstTimestamp", V),
    ("lastTimestamp", V),
    ("eventTime", V),
    ("series", Fields(&[("count", V), ("lastObservedTime", V)])),
];

pub(super) const NODE: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("unschedulable", V),
            (
                "taints",
                Each(&Fields(&[("key", V), ("value", V), ("effect", V)])),
            ),
        ]),
    ),
    (
        "status",
        Fields(&[
            ("conditions", CONDITIONS),
            ("capacity", VALUES),
            ("allocatable", VALUES),
            ("addresses", Each(&Fields(&[("type", V), ("address", V)]))),
            (
                "nodeInfo",
                Fields(&[
                    ("kubeletVersion", V),
                    ("osImage", V),
                    ("kernelVersion", V),
                    ("containerRuntimeVersion", V),
                    ("architecture", V),
                ]),
            ),
        ]),
    ),
];

pub(super) const PHASE: Shape = Fields(&[("phase", V)]);

pub(super) const CLAIM: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("storageClassName", V),
            ("volumeName", V),
            ("volumeMode", V),
            ("accessModes", LIST),
            ("resources", Fields(&[("requests", VALUES)])),
        ]),
    ),
    (
        "status",
        Fields(&[("phase", V), ("capacity", VALUES), ("accessModes", LIST)]),
    ),
];

pub(super) const VOLUME_KIND: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("storageClassName", V),
            ("capacity", VALUES),
            ("accessModes", LIST),
            ("volumeMode", V),
            ("persistentVolumeReclaimPolicy", V),
            ("claimRef", Fields(&[("namespace", V), ("name", V)])),
            ("csi", Fields(&[("driver", V)])),
        ]),
    ),
    ("status", PHASE),
];

pub(super) const SERVICE_ACCOUNT: &[(&str, Shape)] = &[
    ("secrets", Each(&NAMED)),
    ("imagePullSecrets", Each(&NAMED)),
    ("automountServiceAccountToken", V),
];

pub(super) const QUOTA: &[(&str, Shape)] = &[
    ("spec", Fields(&[("hard", VALUES)])),
    ("status", Fields(&[("hard", VALUES), ("used", VALUES)])),
];

pub(super) const LIMIT_RANGE: &[(&str, Shape)] = &[(
    "spec",
    Fields(&[(
        "limits",
        Each(&Fields(&[
            ("type", V),
            ("max", VALUES),
            ("min", VALUES),
            ("default", VALUES),
            ("defaultRequest", VALUES),
        ])),
    )]),
)];

pub(super) const AUTOSCALER: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("scaleTargetRef", REF),
            ("minReplicas", V),
            ("maxReplicas", V),
            (
                "metrics",
                Each(&Fields(&[
                    ("type", V),
                    (
                        "resource",
                        Fields(&[
                            ("name", V),
                            (
                                "target",
                                Fields(&[
                                    ("type", V),
                                    ("averageUtilization", V),
                                    ("averageValue", V),
                                ]),
                            ),
                        ]),
                    ),
                ])),
            ),
        ]),
    ),
    (
        "status",
        Fields(&[
            ("currentReplicas", V),
            ("desiredReplicas", V),
            ("lastScaleTime", V),
            ("conditions", CONDITIONS),
        ]),
    ),
];

pub(super) const DISRUPTION_BUDGET: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("minAvailable", V),
            ("maxUnavailable", V),
            ("selector", SELECTOR),
        ]),
    ),
    (
        "status",
        Fields(&[
            ("currentHealthy", V),
            ("desiredHealthy", V),
            ("disruptionsAllowed", V),
            ("expectedPods", V),
            ("conditions", CONDITIONS),
        ]),
    ),
];

/// Its revision number; `data` is a whole pod template.
pub(super) const REVISION: &[(&str, Shape)] = &[("revision", V)];

pub(super) const POD_METRICS: &[(&str, Shape)] = &[
    ("timestamp", V),
    ("window", V),
    (
        "containers",
        Each(&Fields(&[("name", V), ("usage", VALUES)])),
    ),
];

pub(super) const NODE_METRICS: &[(&str, Shape)] =
    &[("timestamp", V), ("window", V), ("usage", VALUES)];
