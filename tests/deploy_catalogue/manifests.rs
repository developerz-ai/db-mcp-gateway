//! The Helm chart and the kustomize base against the gateway's contract:
//! shutdown drain, probes, restricted security context, the crate version,
//! and a default config that parses.

use std::process::Command;

use db_mcp_gateway::config::ConfigFile;
use regex::Regex;
use serde_json::Value;

use crate::{docker_is_up, read, root, yaml};

/// Spec 09 §Shutdown: 80 s request drain + 20 s detached audit + 10 s pool
/// close, and 10 s to spare.
const SHUTDOWN_DRAIN_SECONDS: u64 = 120;
/// The longest state-DB stall that must leave the pods in their Service.
const STALL_SECONDS: u64 = 18;

#[test]
fn chart_and_kustomize_keep_the_shutdown_and_security_contract() {
    let values = yaml("deploy/helm/db-mcp-gateway/values.yaml");
    let pre_stop = values["preStopSleepSeconds"].as_u64().unwrap();
    assert!(
        values["terminationGracePeriodSeconds"].as_u64().unwrap()
            >= SHUTDOWN_DRAIN_SECONDS + pre_stop
    );
    assert_restricted(
        &values["podSecurityContext"],
        &values["securityContext"],
        "values.yaml",
    );

    let deployment = yaml("deploy/kustomize/base/deployment.yaml");
    let pod = &deployment["spec"]["template"]["spec"];
    let container = &pod["containers"][0];
    let pre_stop = container["lifecycle"]["preStop"]["sleep"]["seconds"]
        .as_u64()
        .unwrap();
    assert!(
        pod["terminationGracePeriodSeconds"].as_u64().unwrap() >= SHUTDOWN_DRAIN_SECONDS + pre_stop
    );
    assert_restricted(
        &pod["securityContext"],
        &container["securityContext"],
        "kustomize base",
    );
    assert_probes(container, "HTTPS", "kustomize base");
    let startup = &container["startupProbe"];
    let budget =
        startup["periodSeconds"].as_u64().unwrap() * startup["failureThreshold"].as_u64().unwrap();
    assert!(
        budget >= 60,
        "kustomize startupProbe shorter than STATE_DB_CONNECT_TIMEOUT_SECONDS"
    );
}

/// The gateway port opens only once the state DB is reached and migrated, so
/// a kubelet that asked it whether the process lives would kill a migration.
/// Readiness is about serving, so it asks that port.
fn assert_probes(container: &Value, scheme: &str, at: &str) {
    for probe in ["startupProbe", "livenessProbe"] {
        let get = &container[probe]["httpGet"];
        assert_eq!(get["path"], "/healthz", "{at}: {probe}");
        assert_eq!(get["port"], "metrics", "{at}: {probe}");
        assert!(get["scheme"].is_null(), "{at}: {probe} speaks plain HTTP");
    }
    let readiness = &container["readinessProbe"];
    assert_eq!(readiness["httpGet"]["path"], "/readyz", "{at}");
    assert_eq!(readiness["httpGet"]["port"], "gateway", "{at}");
    assert_eq!(readiness["httpGet"]["scheme"], scheme, "{at}");
    let tolerated = readiness["periodSeconds"].as_u64().unwrap()
        * readiness["failureThreshold"].as_u64().unwrap();
    assert!(
        tolerated > STALL_SECONDS,
        "{at}: a stall of the state DB every replica shares takes all of them out"
    );
    assert_eq!(
        container["terminationMessagePolicy"], "FallbackToLogsOnError",
        "{at}: why boot failed is not in the pod's status"
    );
}

/// Docker kills after 10 s unless told otherwise: calls and the audit rows of
/// their outcomes would be lost. After a reboot it starts only what says so,
/// and a first boot that migrates is not unhealthy yet.
#[test]
fn compose_gives_the_gateway_time_to_shut_down() {
    let guide = read("website/docs/deployment/quickstart.md");
    let after = guide.split_once("```yaml\n# docker-compose.yml\n");
    let (guide, _) = after.unwrap().1.split_once("\n```").unwrap();
    let example = read("examples/docker-compose.yml");
    for (at, text) in [("quickstart", guide), ("example", &example)] {
        let compose: Value = serde_saphyr::from_str(text).unwrap();
        for service in ["gateway", "state-db"] {
            let restart = &compose["services"][service]["restart"];
            assert_eq!(restart, "unless-stopped", "{at}: {service}");
        }
        let start = &compose["services"]["gateway"]["healthcheck"]["start_period"];
        assert_eq!(start, "60s", "{at}");
        let grace = compose["services"]["gateway"]["stop_grace_period"].as_str();
        let seconds = grace.and_then(|grace| grace.strip_suffix('s')?.parse::<u64>().ok());
        assert!(seconds >= Some(SHUTDOWN_DRAIN_SECONDS), "{at}: {grace:?}");
    }
}

/// The chart rendered with `values` (a file of its `ci/`) and `set`, one
/// manifest each; `None` without docker. The image is the one
/// `bin/check-deploy` pins.
fn rendered(values: &str, set: &[&str]) -> Option<Vec<Value>> {
    if !docker_is_up() {
        eprintln!("skipping: docker is not available to render the chart");
        return None;
    }
    let pinned = read("bin/check-deploy");
    let helm = Regex::new(r"(?m)^HELM=(\S+)$")
        .unwrap()
        .captures(&pinned)
        .expect("HELM image in bin/check-deploy")[1]
        .to_owned();
    let chart = "/deploy/helm/db-mcp-gateway";
    let output = Command::new("docker")
        .args(["run", "--rm", "--network=none", "-v"])
        .arg(format!("{}:/deploy:ro", root().join("deploy").display()))
        .args([helm.as_str(), "template", "gw", chart, "-f"])
        .arg(format!("{chart}/ci/{values}"))
        .args(set.iter().flat_map(|value| ["--set", *value]))
        .output()
        .expect("run docker");
    assert!(
        output.status.success(),
        "helm template failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifests = String::from_utf8(output.stdout).unwrap();
    Some(
        manifests
            .split("\n---\n")
            .map(|doc| serde_saphyr::from_str(doc).unwrap_or_else(|e| panic!("{e}: {doc}")))
            .filter(|doc: &Value| !doc.is_null())
            .collect(),
    )
}

fn of_kind<'a>(manifests: &'a [Value], kind: &str) -> &'a Value {
    let mut found = manifests.iter().filter(|doc| doc["kind"] == kind);
    let one = found.next().unwrap_or_else(|| panic!("no {kind}"));
    assert!(found.next().is_none(), "more than one {kind}");
    one
}

#[test]
fn the_rendered_chart_keeps_the_probe_contract() {
    for (values, scheme) in [
        ("full-values.yaml", "HTTPS"),
        ("plain-http-values.yaml", "HTTP"),
    ] {
        let Some(manifests) = rendered(values, &[]) else {
            return;
        };
        let pod = &of_kind(&manifests, "Deployment")["spec"]["template"]["spec"];
        assert_probes(&pod["containers"][0], scheme, values);
    }
}

/// Values that 2.x has rendered since before the chart named a health port: the
/// entry stands once, and the probes ask the metrics port where it answers the
/// kubelet, else the gateway's.
#[test]
fn extra_env_replaces_what_the_chart_sets() {
    let metrics = serde_json::json!({"path": "/healthz", "port": "metrics"});
    let own = serde_json::json!({"path": "/healthz", "port": "gateway", "scheme": "HTTPS"});
    for (name, bind, asked) in [
        ("METRICS_BIND", "0.0.0.0:9090", &metrics),
        ("METRICS_BIND", "[::]:9090", &own),
        ("METRICS_BIND", "0.0.0.0:9191", &own),
        ("METRICS_BIND", "127.0.0.1:9090", &own),
        ("GATEWAY_BIND", "0.0.0.0:8443", &metrics),
        ("GATEWAY_BIND", "[::]:8443", &own),
    ] {
        let set = format!("extraEnv[0].name={name},extraEnv[0].value={bind}");
        let Some(manifests) = rendered("full-values.yaml", &[set.as_str()]) else {
            return;
        };
        let pod = &of_kind(&manifests, "Deployment")["spec"]["template"]["spec"];
        let gateway = &pod["containers"][0];
        let env = gateway["env"].as_array().unwrap();
        let binds: Vec<_> = env.iter().filter(|e| e["name"] == name).collect();
        assert_eq!(binds.len(), 1, "{binds:?}");
        assert_eq!(binds[0]["value"], bind);
        for probe in ["startupProbe", "livenessProbe"] {
            assert_eq!(gateway[probe]["httpGet"], *asked, "{name}={bind}: {probe}");
        }
    }
}

/// A floor of 1 needs every replica where there is one, and would block every
/// node drain: so not there, unless the operator set it. What is set is kept,
/// whatever it blocks.
#[test]
fn a_single_replica_can_be_evicted_unless_a_floor_is_set() {
    // Two replicas, and the field that overlays of 2.x patch.
    let base = yaml("deploy/kustomize/base/pdb.yaml");
    assert_eq!(base["spec"]["minAvailable"], 1);
    const FLOOR: &str = "podDisruptionBudget.minAvailable";
    let one = Value::from(1);
    for (set, min, max) in [
        ("replicaCount=1".to_owned(), Value::Null, &one),
        ("replicaCount=2".to_owned(), one.clone(), &Value::Null),
        (
            "autoscaling.enabled=true,autoscaling.minReplicas=1".to_owned(),
            Value::Null,
            &one,
        ),
        (
            "autoscaling.enabled=true,replicaCount=1".to_owned(),
            one.clone(),
            &Value::Null,
        ),
        (
            format!("replicaCount=1,{FLOOR}=1"),
            one.clone(),
            &Value::Null,
        ),
        (format!("replicaCount=1,{FLOOR}=0"), 0.into(), &Value::Null),
        (
            format!("replicaCount=2,{FLOOR}=100%"),
            "100%".into(),
            &Value::Null,
        ),
    ] {
        let Some(manifests) = rendered("plain-http-values.yaml", &[set.as_str()]) else {
            return;
        };
        let spec = &of_kind(&manifests, "PodDisruptionBudget")["spec"];
        assert_eq!(spec["minAvailable"], min, "{set}");
        assert_eq!(spec["maxUnavailable"], *max, "{set}");
    }
}

/// The check is only worth its pod if it sees what the gateway will see, and
/// it must never be sent the gateway's traffic.
#[test]
fn the_config_check_runs_what_the_deployment_runs() {
    // As long as a name may be, and what a cut one becomes with the suffix.
    let long = format!("{}-config-check", "a".repeat(50));
    let set = format!("nameOverride={long},fullnameOverride={long}");
    let Some(manifests) = rendered("full-values.yaml", &[set.as_str()]) else {
        return;
    };
    let job = of_kind(&manifests, "Job");
    let deployment = of_kind(&manifests, "Deployment");
    let check = &job["spec"]["template"]["spec"]["containers"][0];
    let gateway = &deployment["spec"]["template"]["spec"]["containers"][0];
    assert_eq!(check["args"], serde_json::json!(["--check"]));
    for same in ["image", "env", "securityContext"] {
        assert_eq!(check[same], gateway[same], "{same}");
    }
    let mounts = |container: &Value| -> Vec<Value> {
        let mounts = container["volumeMounts"].as_array().unwrap();
        // `/tmp` is scratch space.
        let kept = mounts.iter().filter(|mount| mount["name"] != "tmp");
        kept.cloned().collect()
    };
    assert_eq!(mounts(check), mounts(gateway));
    let config = |name: &Value| {
        let maps = manifests.iter().filter(|doc| doc["kind"] == "ConfigMap");
        let map = maps.clone().find(|doc| doc["metadata"]["name"] == *name);
        map.unwrap_or_else(|| panic!("no ConfigMap {name}"))["data"]["config.yml"].clone()
    };
    let volume = |workload: &Value| {
        workload["spec"]["template"]["spec"]["volumes"][0]["configMap"]["name"].clone()
    };
    assert_eq!(config(&volume(job)), config(&volume(deployment)));
    assert_ne!(volume(job), volume(deployment), "the hook deletes its own");

    let labels = &job["spec"]["template"]["metadata"]["labels"];
    let selector = deployment["spec"]["selector"]["matchLabels"]
        .as_object()
        .unwrap();
    assert!(
        selector.iter().any(|(key, value)| labels[key] != *value),
        "the check's pod matches the gateway's selector"
    );

    // A second release in the namespace, with a TLS Secret of the operator's.
    let set = format!(
        "fullnameOverride={},tls.certManager.enabled=false,tls.secretName=own",
        "a".repeat(50)
    );
    let Some(neighbour) = rendered("full-values.yaml", &[set.as_str()]) else {
        return;
    };
    let other = of_kind(&neighbour, "Job");
    assert_ne!(
        volume(other),
        volume(deployment),
        "its hook deletes the first one's live config"
    );
    let tls = |job: &Value| {
        let volumes = job["spec"]["template"]["spec"]["volumes"].as_array();
        let tls = volumes.unwrap().iter().find(|v| v["name"] == "tls");
        tls.unwrap()["secret"].clone()
    };
    // cert-manager writes its Secret only once the release is installed.
    let own = serde_json::json!({"secretName": "own", "optional": false});
    assert_eq!(tls(other), own);
    assert_eq!(tls(job)["optional"], true);
}

fn assert_restricted(pod: &Value, container: &Value, at: &str) {
    assert_eq!(pod["runAsNonRoot"], true, "{at}: pod runAsNonRoot");
    assert_eq!(
        pod["seccompProfile"]["type"], "RuntimeDefault",
        "{at}: pod seccomp"
    );
    assert_eq!(
        container["readOnlyRootFilesystem"], true,
        "{at}: readOnlyRootFilesystem"
    );
    assert_eq!(
        container["allowPrivilegeEscalation"], false,
        "{at}: allowPrivilegeEscalation"
    );
    assert_eq!(
        container["capabilities"]["drop"],
        serde_json::json!(["ALL"]),
        "{at}: drop ALL"
    );
}

/// A draining pod is not ready, yet still has audit failures to show: its
/// metrics endpoint stays published, its client port does not.
#[test]
fn only_the_metrics_service_publishes_pods_that_are_not_ready() {
    for path in [
        "deploy/helm/db-mcp-gateway/templates/service.yaml",
        "deploy/kustomize/base/service.yaml",
    ] {
        let text = read(path);
        let (client, metrics) = text.split_once("\n---\n").expect("two Services");
        assert!(client.contains("targetPort: gateway"), "{path}");
        assert!(!client.contains("publishNotReadyAddresses"), "{path}");
        assert!(metrics.contains("targetPort: metrics"), "{path}");
        assert!(
            metrics.contains("\n  publishNotReadyAddresses: true\n"),
            "{path}"
        );
        assert!(!metrics.contains("targetPort: gateway"), "{path}");
        assert_eq!(metrics.matches("targetPort:").count(), 1, "{path}");
    }
}

#[test]
fn deploy_pins_the_crate_version_and_parsing_configs() {
    let version = env!("CARGO_PKG_VERSION");
    let chart = yaml("deploy/helm/db-mcp-gateway/Chart.yaml");
    assert_eq!(chart["appVersion"], version, "Chart.yaml appVersion");
    let kustomization = yaml("deploy/kustomize/base/kustomization.yaml");
    assert_eq!(
        kustomization["images"][0]["newTag"], version,
        "kustomize image tag"
    );

    let values = yaml("deploy/helm/db-mcp-gateway/values.yaml");
    let chart_config = values["config"].as_str().unwrap();
    for (at, raw) in [
        ("chart config", chart_config.to_owned()),
        (
            "kustomize config.yml",
            read("deploy/kustomize/base/config.yml"),
        ),
    ] {
        if let Err(err) = ConfigFile::from_yaml_str(&raw) {
            panic!("{at} does not parse: {err}");
        }
    }
}
