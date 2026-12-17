//! Pods and the workloads that run them.

use super::Shape::{self, Each, Fields, Keys, Present, Value as V};
use super::{CONDITIONS, NAMED, REF, SELECTOR, VALUES};

const PORT: Shape = Fields(&[("port", V)]);

/// Its type and port: a path can carry a query string, a header a credential,
/// a command anything.
const PROBE: Shape = Fields(&[
    ("httpGet", Fields(&[("port", V), ("scheme", V)])),
    ("tcpSocket", PORT),
    ("grpc", PORT),
    ("exec", Present),
    ("initialDelaySeconds", V),
    ("periodSeconds", V),
    ("timeoutSeconds", V),
    ("failureThreshold", V),
]);

const CONTAINER: Shape = Fields(&[
    ("name", V),
    ("image", V),
    (
        "ports",
        Each(&Fields(&[
            ("name", V),
            ("containerPort", V),
            ("protocol", V),
        ])),
    ),
    (
        "resources",
        Fields(&[("requests", VALUES), ("limits", VALUES)]),
    ),
    ("livenessProbe", PROBE),
    ("readinessProbe", PROBE),
    ("startupProbe", PROBE),
    (
        "volumeMounts",
        Each(&Fields(&[("name", V), ("readOnly", V)])),
    ),
]);

/// Its name and its type.
const VOLUME: Shape = Fields(&[
    ("name", V),
    ("persistentVolumeClaim", Fields(&[("claimName", V)])),
    ("ephemeral", Present),
    ("configMap", NAMED),
    ("secret", Fields(&[("secretName", V)])),
    ("emptyDir", Present),
    ("hostPath", Present),
    ("projected", Present),
    ("downwardAPI", Present),
    ("csi", Fields(&[("driver", V)])),
    ("nfs", Present),
]);

const POD_SPEC: Shape = Fields(&[
    ("containers", Each(&CONTAINER)),
    ("initContainers", Each(&CONTAINER)),
    ("volumes", Each(&VOLUME)),
    ("nodeName", V),
    ("serviceAccountName", V),
    ("restartPolicy", V),
]);

const TEMPLATE: Shape = Fields(&[
    (
        "metadata",
        Fields(&[("labels", VALUES), ("annotations", Keys("annotation_keys"))]),
    ),
    ("spec", POD_SPEC),
]);

/// The reason and exit code of a container's end, never its message.
const STATE: Shape = Fields(&[
    ("running", Fields(&[("startedAt", V)])),
    ("waiting", Fields(&[("reason", V)])),
    (
        "terminated",
        Fields(&[
            ("reason", V),
            ("exitCode", V),
            ("signal", V),
            ("startedAt", V),
            ("finishedAt", V),
        ]),
    ),
]);

const CONTAINER_STATUS: Shape = Each(&Fields(&[
    ("name", V),
    ("image", V),
    ("ready", V),
    ("started", V),
    ("restartCount", V),
    ("state", STATE),
    ("lastState", STATE),
]));

pub(super) const POD: &[(&str, Shape)] = &[
    ("spec", POD_SPEC),
    (
        "status",
        Fields(&[
            ("phase", V),
            ("reason", V),
            ("conditions", CONDITIONS),
            ("containerStatuses", CONTAINER_STATUS),
            ("initContainerStatuses", CONTAINER_STATUS),
            ("podIP", V),
            ("hostIP", V),
            ("startTime", V),
            ("qosClass", V),
        ]),
    ),
];

const WORKLOAD_SPEC: Shape = Fields(&[
    ("replicas", V),
    ("selector", SELECTOR),
    ("template", TEMPLATE),
    ("paused", V),
    ("strategy", Fields(&[("type", V)])),
    ("updateStrategy", Fields(&[("type", V)])),
    ("serviceName", V),
    ("minReadySeconds", V),
    ("progressDeadlineSeconds", V),
    ("parallelism", V),
    ("completions", V),
    ("backoffLimit", V),
    ("activeDeadlineSeconds", V),
    ("suspend", V),
]);

/// Counts, conditions and times of every workload kind; each reports some.
const WORKLOAD_STATUS: Shape = Fields(&[
    ("observedGeneration", V),
    ("replicas", V),
    ("readyReplicas", V),
    ("updatedReplicas", V),
    ("availableReplicas", V),
    ("unavailableReplicas", V),
    ("currentReplicas", V),
    ("fullyLabeledReplicas", V),
    ("currentNumberScheduled", V),
    ("desiredNumberScheduled", V),
    ("numberReady", V),
    ("numberAvailable", V),
    ("numberMisscheduled", V),
    ("updatedNumberScheduled", V),
    ("active", V),
    ("succeeded", V),
    ("failed", V),
    ("startTime", V),
    ("completionTime", V),
    ("conditions", CONDITIONS),
]);

pub(super) const WORKLOAD: &[(&str, Shape)] =
    &[("spec", WORKLOAD_SPEC), ("status", WORKLOAD_STATUS)];

pub(super) const CRONJOB: &[(&str, Shape)] = &[
    (
        "spec",
        Fields(&[
            ("schedule", V),
            ("timeZone", V),
            ("suspend", V),
            ("concurrencyPolicy", V),
            ("jobTemplate", Fields(&[("spec", WORKLOAD_SPEC)])),
        ]),
    ),
    (
        "status",
        Fields(&[
            ("lastScheduleTime", V),
            ("lastSuccessfulTime", V),
            ("active", Each(&REF)),
        ]),
    ),
];
