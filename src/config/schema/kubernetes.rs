//! `servers[].kubernetes:`: how the gateway reaches one cluster, and the
//! named things its riskier tools may touch there. Everything absent is
//! refused: no `job_run:` entry means no CronJob can be started.

use std::io::Read;
use std::path::PathBuf;

use reqwest::Certificate;
use serde::Deserialize;
use url::Url;

use super::super::shown::path_name;

/// The block as written on a `kind: kubernetes` server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesTarget {
    /// PEM bundle the API server's certificate must chain to. The only trust
    /// root: system roots are never consulted.
    pub ca_file: PathBuf,
    /// What `ca_file` held when the config was loaded; the file is not read
    /// again.
    #[serde(skip)]
    pub ca: Vec<Certificate>,
    /// The gateway's own service-account token. Read again for every call, so
    /// a token the kubelet rotated is in use at once.
    pub token_file: PathBuf,
    /// Loki base URL behind `logs_query`; absent → the tool is not offered.
    #[serde(default)]
    pub loki_url: Option<Url>,
    /// Whose logs a Loki with tenants is asked for, sent with every request.
    /// The operator's alone: no argument of a call reaches it.
    #[serde(default)]
    pub loki_tenant: Option<String>,
    /// The stream label that sets this cluster's logs apart in a Loki that
    /// others write to as well. Every query of this server carries it, and
    /// free LogQL, which could not be held to it, is refused. Required when
    /// another server shares `loki_url`, tenant or not.
    #[serde(default)]
    pub loki_selector: Option<ClusterSelector>,
    /// Prometheus base URL behind `metrics_query`.
    #[serde(default)]
    pub prometheus_url: Option<Url>,
    /// [`Self::loki_tenant`], for a Prometheus API with tenants (Mimir, Cortex).
    #[serde(default)]
    pub prometheus_tenant: Option<String>,
    /// [`Self::loki_selector`], for a Prometheus others write to as well.
    #[serde(default)]
    pub prometheus_selector: Option<ClusterSelector>,
    /// The CronJobs `job_run` may start a run of.
    #[serde(default)]
    pub job_run: Vec<CronJobRef>,
    /// The service accounts `mint_kube_token` may issue a token for.
    #[serde(default)]
    pub mint_service_accounts: Vec<ServiceAccountRef>,
}

/// `{ label: cluster, value: prod-eu }`: the label that is one cluster's in a
/// backend several write to. The gateway's own matcher, never the caller's.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClusterSelector {
    pub label: String,
    pub value: String,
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

/// Far more than any cluster's CA bundle.
pub(in crate::config) const CA_MAX_BYTES: u64 = 1024 * 1024;

impl KubernetesTarget {
    /// Read `ca_file` into `ca`. A device or a pipe could block the start or
    /// never end, so only a regular file is opened and only so much is read.
    pub(super) fn read_ca(mut self) -> Result<Self, String> {
        let path = path_name(&self.ca_file);
        let unreadable = |err: std::io::Error| format!("`ca_file` {path} is not readable: {err}");
        if !std::fs::metadata(&self.ca_file)
            .map_err(unreadable)?
            .is_file()
        {
            return Err(format!("`ca_file` {path} is not a regular file"));
        }
        let file = std::fs::File::open(&self.ca_file).map_err(unreadable)?;
        let mut pem = Vec::new();
        file.take(CA_MAX_BYTES + 1)
            .read_to_end(&mut pem)
            .map_err(unreadable)?;
        if pem.len() as u64 > CA_MAX_BYTES {
            return Err(format!("`ca_file` {path} is larger than 1 MiB"));
        }
        let certs = Certificate::from_pem_bundle(&pem).unwrap_or_default();
        // Only building a client reads the certificates themselves. No
        // certificate at all would leave the system roots as the only trust.
        let builder = reqwest::Client::builder().tls_certs_only(certs.clone());
        if certs.is_empty() || builder.build().is_err() {
            return Err(format!(
                "`ca_file` {path} is not a PEM bundle of certificates"
            ));
        }
        self.ca = certs;
        Ok(self)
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

    #[test]
    fn an_absent_allowlist_allows_nothing() {
        let bare = target("{ca_file: /ca, token_file: /token}");
        assert!(!bare.allows_job("web", "report"));
        assert!(!bare.allows_token_for("web", "reader"));
    }
}
