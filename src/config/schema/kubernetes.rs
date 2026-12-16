//! `servers[].kubernetes:`: how the gateway reaches one cluster, and the
//! named things its riskier tools may touch there. Everything absent is
//! refused: no `exec:` entry means no `k8s_exec`.

use std::path::PathBuf;

use serde::Deserialize;
use url::Url;

/// The block as written on a `kind: kubernetes` server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesTarget {
    /// PEM bundle the API server's certificate must chain to. The only trust
    /// root: system roots are never consulted.
    pub ca_file: PathBuf,
    /// The gateway's own service-account token. Read again for every call, so
    /// a token the kubelet rotated is in use at once.
    pub token_file: PathBuf,
    /// Loki base URL behind `logs_query`; absent → the tool is not offered.
    #[serde(default)]
    pub loki_url: Option<Url>,
    /// Prometheus base URL behind `metrics_query`.
    #[serde(default)]
    pub prometheus_url: Option<Url>,
    /// Where Argo CD `Application` objects live.
    #[serde(default = "default_argocd_namespace")]
    pub argocd_namespace: String,
    /// What `k8s_exec` may run, per namespace.
    #[serde(default)]
    pub exec: Vec<ExecRule>,
    /// The CronJobs `job_run` may start a run of.
    #[serde(default)]
    pub job_run: Vec<CronJobRef>,
    /// The service accounts `mint_kube_token` may issue a token for.
    #[serde(default)]
    pub mint_service_accounts: Vec<ServiceAccountRef>,
}

fn default_argocd_namespace() -> String {
    "argocd".to_owned()
}

/// One namespace's `k8s_exec` allowance: exact argv lists, or anything at all.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecRule {
    pub namespace: String,
    /// Each entry is one whole argv; a call must match it element for element.
    #[serde(default)]
    pub commands: Vec<Vec<String>>,
    /// Any argv. The caller then reaches whatever the container reaches, its
    /// mounted Secrets and environment included.
    #[serde(default)]
    pub any_command: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CronJobRef {
    pub namespace: String,
    pub cronjob: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountRef {
    pub namespace: String,
    pub name: String,
}

impl KubernetesTarget {
    /// Whether `exec:` lets `argv` run in `namespace`.
    pub fn allows_exec(&self, namespace: &str, argv: &[String]) -> bool {
        self.exec
            .iter()
            .filter(|rule| rule.namespace == namespace)
            .any(|rule| rule.any_command || rule.commands.iter().any(|allowed| allowed == argv))
    }

    pub fn allows_job(&self, namespace: &str, cronjob: &str) -> bool {
        self.job_run
            .iter()
            .any(|job| job.namespace == namespace && job.cronjob == cronjob)
    }

    pub fn allows_token_for(&self, namespace: &str, service_account: &str) -> bool {
        self.mint_service_accounts
            .iter()
            .any(|sa| sa.namespace == namespace && sa.name == service_account)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(yaml: &str) -> KubernetesTarget {
        serde_saphyr::from_str_with_options(yaml, crate::config::yaml::non_leaking_options())
            .expect("block parses")
    }

    fn argv(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| w.to_string()).collect()
    }

    #[test]
    fn an_absent_allowlist_allows_nothing() {
        let bare = target("{ca_file: /ca, token_file: /token}");
        assert!(!bare.allows_exec("web", &argv(&["id"])));
        assert!(!bare.allows_job("web", "report"));
        assert!(!bare.allows_token_for("web", "reader"));
        assert_eq!(bare.argocd_namespace, "argocd");
    }

    #[test]
    fn exec_matches_the_whole_argv_in_its_own_namespace() {
        let k8s = target(
            "ca_file: /ca\ntoken_file: /token\nexec:\n\
             - {namespace: web, commands: [[bin/status, --short]]}\n\
             - {namespace: scratch, any_command: true}\n",
        );
        assert!(k8s.allows_exec("web", &argv(&["bin/status", "--short"])));
        for refused in [
            argv(&["bin/status"]),
            argv(&["bin/status", "--short", ";", "env"]),
            argv(&["sh", "-c", "bin/status --short"]),
            argv(&[]),
        ] {
            assert!(!k8s.allows_exec("web", &refused), "{refused:?}");
        }
        assert!(!k8s.allows_exec("other", &argv(&["bin/status", "--short"])));
        assert!(k8s.allows_exec("scratch", &argv(&["sh"])));
    }
}
