//! `servers[].kubernetes:`: how the gateway reaches one cluster, and the
//! named things its riskier tools may touch there. Everything absent is
//! refused: no `job_run:` entry means no CronJob can be started.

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
    /// The CronJobs `job_run` may start a run of.
    #[serde(default)]
    pub job_run: Vec<CronJobRef>,
    /// The service accounts `mint_kube_token` may issue a token for.
    #[serde(default)]
    pub mint_service_accounts: Vec<ServiceAccountRef>,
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

    #[test]
    fn an_absent_allowlist_allows_nothing() {
        let bare = target("{ca_file: /ca, token_file: /token}");
        assert!(!bare.allows_job("web", "report"));
        assert!(!bare.allows_token_for("web", "reader"));
    }
}
