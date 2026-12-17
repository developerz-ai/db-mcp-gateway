//! Events: what happened to which object, never what anybody wrote about it.

use super::REF;
use super::Shape::{self, Fields, OneOf, Value as V};

/// The reasons Kubernetes' own components give an event, from their source
/// at v1.34: the kubelet (`pkg/kubelet/events/event.go`, and `Evicted` from
/// its eviction manager), the scheduler (`pkg/scheduler/schedule_one.go`),
/// the pod controllers (`pkg/controller/controller_utils.go`), the deployment
/// controller (`ScalingReplicaSet`), the job controller and its finished
/// conditions, and the cronjob controller (`cronjob_controllerv2.go`); and
/// node-problem-detector's `OOMKilling`. Anybody who may create an event can
/// write any reason, so any other one is `other`.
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

/// Type, a known reason and the object, never the message: a kubelet's can
/// quote what a probe printed. `k8s_events` reads events through this shape
/// too, so both tools judge a reason by the one list.
pub(super) const EVENT: &[(&str, Shape)] = &[
    ("type", V),
    ("reason", OneOf(EVENT_REASONS, "other")),
    ("involvedObject", REF),
    ("source", Fields(&[("component", V)])),
    ("reportingController", V),
    ("count", V),
    ("firstTimestamp", V),
    ("lastTimestamp", V),
    ("eventTime", V),
    ("series", Fields(&[("count", V), ("lastObservedTime", V)])),
];
