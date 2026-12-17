//! Events: what happened to which object, never what anybody wrote about it.

use super::Shape::{self, Fields, OneOf, Value as V};

/// The reasons Kubernetes' own components give an event, from their source
/// at v1.34: the kubelet (`pkg/kubelet/events/event.go`, and `Evicted` from
/// its eviction manager), the scheduler (`pkg/scheduler/schedule_one.go`),
/// the pod controllers (`pkg/controller/controller_utils.go`), the deployment
/// controller (`ScalingReplicaSet`), the job controller and its finished
/// conditions, and the cronjob controller (`cronjob_controllerv2.go`); and
/// node-problem-detector's `OOMKilling`; and
/// `FailedToRetrieveImagePullSecret`, which the kubelet writes as a literal
/// (`pkg/kubelet/kubelet_pods.go`). Anybody who may create an event can write
/// any reason, so any other one is `other`.
const EVENT_REASONS: &[&str] = &[
    // kubelet: containers, pods, images
    "Created",
    "Started",
    "Failed",
    "Killing",
    "Preempting",
    "BackOff",
    "ExceededGracePeriod",
    "FailedKillPod",
    "FailedCreatePodContainer",
    "NetworkNotReady",
    "ResizeDeferred",
    "ResizeInfeasible",
    "ResizeCompleted",
    "Pulling",
    "Pulled",
    "InspectFailed",
    "ErrImageNeverPull",
    // kubelet: nodes and volumes
    "NodeReady",
    "NodeNotReady",
    "NodeSchedulable",
    "NodeNotSchedulable",
    "Starting",
    "KubeletSetupFailed",
    "FailedAttachVolume",
    "FailedMount",
    "VolumeResizeFailed",
    "VolumeResizeSuccessful",
    "FileSystemResizeFailed",
    "VolumePermissionChangeInProgress",
    "FileSystemResizeSuccessful",
    "FailedMapVolume",
    "AlreadyMountedVolume",
    "SuccessfulAttachVolume",
    "SuccessfulMountVolume",
    "Rebooted",
    "Shutdown",
    "ContainerGCFailed",
    "ImageGCFailed",
    "FailedNodeAllocatableEnforcement",
    "NodeAllocatableEnforced",
    "SandboxChanged",
    "FailedCreatePodSandBox",
    "FailedPodSandBoxStatus",
    "FailedMountOnFilesystemMismatch",
    "FailedPrepareDynamicResources",
    "PossibleMemoryBackedVolumesOnDisk",
    "CgroupV1",
    "InvalidDiskCapacity",
    "FreeDiskSpaceFailed",
    // kubelet: probes, sync, hooks, eviction
    "Unhealthy",
    "ProbeWarning",
    "FailedSync",
    "FailedValidation",
    "FailedPostStartHook",
    "FailedPreStopHook",
    "Evicted",
    "FailedToRetrieveImagePullSecret",
    // scheduler
    "Scheduled",
    "FailedScheduling",
    // pod, deployment, job and cronjob controllers
    "SuccessfulCreate",
    "FailedCreate",
    "SuccessfulDelete",
    "FailedDelete",
    "ScalingReplicaSet",
    "Completed",
    "Suspended",
    "Resumed",
    "TooManySucceededPods",
    "UnknownCompletionMode",
    "BackoffLimitExceeded",
    "DeadlineExceeded",
    "MaxFailedIndexesExceeded",
    "FailedIndexes",
    "PodFailurePolicy",
    "SuccessPolicy",
    "SawCompletedJob",
    "UnexpectedJob",
    "MissingJob",
    "MissSchedule",
    "JobAlreadyActive",
    "FailedGet",
    "UnParseableCronJobSchedule",
    "UnparseableSchedule",
    "UnknownTimeZone",
    "InvalidSchedule",
    "UnsupportedSchedule",
    // node-problem-detector
    "OOMKilling",
];

/// The types an event has: `EventTypeNormal` and `EventTypeWarning` of
/// `k8s.io/api/core/v1`.
const EVENT_TYPES: &[&str] = &["Normal", "Warning"];

/// The built-in kinds an event of Kubernetes' own components is about. An
/// event about any other kind says `other`.
const OBJECT_KINDS: &[&str] = &[
    "Pod",
    "Node",
    "Namespace",
    "Service",
    "Endpoints",
    "EndpointSlice",
    "ConfigMap",
    "Secret",
    "ServiceAccount",
    "PersistentVolumeClaim",
    "PersistentVolume",
    "StorageClass",
    "VolumeAttachment",
    "ReplicationController",
    "ReplicaSet",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "Job",
    "CronJob",
    "HorizontalPodAutoscaler",
    "PodDisruptionBudget",
    "Ingress",
    "NetworkPolicy",
    "ResourceQuota",
    "LimitRange",
];

/// What happened (a known reason, a known type) to which kind of object (a
/// built-in kind), how often and when. Nothing an event's writer chooses
/// freely: no message, note, action, component, controller, instance, host,
/// field path, the object's name or namespace, the event's own name or label.
/// The caller reads the objects themselves with `k8s_get`. A kubelet's message
/// can quote what a probe printed, and anybody who may create an event may
/// write any of the rest. `k8s_events` reads events through this shape too,
/// so both tools show an event alike.
/// Of the event's metadata, its creation time alone: the API server sets it,
/// and a legacy event may carry no other.
pub(super) const EVENT_METADATA: Shape = Fields(&[("creationTimestamp", V)]);

pub(super) const EVENT: &[(&str, Shape)] = &[
    ("reason", OneOf(EVENT_REASONS, "other")),
    ("type", OneOf(EVENT_TYPES, "other")),
    (
        "involvedObject",
        Fields(&[("kind", OneOf(OBJECT_KINDS, "other"))]),
    ),
    ("count", V),
    ("firstTimestamp", V),
    ("lastTimestamp", V),
    // The events.k8s.io API dates an event here instead: typed times and a
    // count, parsed by the API server.
    ("eventTime", V),
    ("series", Fields(&[("count", V), ("lastObservedTime", V)])),
];
