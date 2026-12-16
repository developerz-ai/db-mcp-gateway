//! HTTPS to one cluster's API server, for one tool call.
//!
//! A client lives as long as the call it serves: the CA bundle and the
//! gateway's token are read again each time, so a rotated token or a reloaded
//! config is in use at once and nothing has to be invalidated. The API
//! server's certificate must chain to the configured CA, no redirect is
//! followed and no proxy from the environment is used, so the token reaches
//! that server only.

use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderValue};
use reqwest::{Certificate, Method, RequestBuilder, Response};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use url::Url;

use crate::config::{KubernetesTarget, Password, Server};

use super::ClusterError;

/// Most bytes read from one API answer. A list is asked for in bounded pages,
/// so only a pathological object passes this.
const BODY_MAX_BYTES: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// How a change is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Write {
    Create,
    MergePatch,
}

impl Write {
    fn method(self) -> Method {
        match self {
            Self::Create => Method::POST,
            Self::MergePatch => Method::PATCH,
        }
    }

    fn content_type(self) -> &'static str {
        match self {
            Self::MergePatch => "application/merge-patch+json",
            Self::Create => "application/json",
        }
    }
}

/// No `Debug` of the token: `SecretString` redacts itself.
#[derive(Debug)]
pub struct ClusterClient {
    http: reqwest::Client,
    base: Url,
    token: SecretString,
    deadline: Instant,
}

/// `https://<host>:<port>/`; `Err` when `host` is more than a host.
pub fn base_url(server: &Server) -> Result<Url, ClusterError> {
    let bad = ClusterError::Config("host");
    if server.host.contains(['/', '@', '?', '#', '\\']) || server.host.trim() != server.host {
        return Err(bad);
    }
    let url = Url::parse(&format!("https://{}:{}/", server.host, server.port)).map_err(|_| bad)?;
    match url.host_str() {
        Some(host) if !host.is_empty() => Ok(url),
        _ => Err(bad),
    }
}

impl ClusterClient {
    /// Every request of the call shares `budget`.
    pub async fn open(server: &Server, budget: Duration) -> Result<Self, ClusterError> {
        let target = server
            .kubernetes
            .as_ref()
            .ok_or(ClusterError::Config("kubernetes"))?;
        let certs = ca_bundle(target).await?;
        let http = plain_builder()
            .tls_certs_only(certs)
            .https_only(true)
            .build()
            .map_err(|_| ClusterError::Config("ca_file"))?;
        let token = Password::File(target.token_file.clone())
            .resolve_async()
            .await
            .map_err(|_| ClusterError::Config("token_file"))?;
        Ok(Self {
            http,
            base: base_url(server)?,
            token,
            deadline: Instant::now() + budget,
        })
    }

    /// `path` is built from checked names ([`super::name`]) only.
    fn request(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
    ) -> Result<RequestBuilder, ClusterError> {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(ClusterError::Timeout);
        }
        let mut url = self.base.clone();
        url.set_path(path);
        // `bearer_auth` marks the header sensitive, so no debug output of the
        // request shows it.
        Ok(self
            .http
            .request(method, url)
            .query(query)
            .bearer_auth(self.token.expose_secret())
            .timeout(remaining))
    }

    pub async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, ClusterError> {
        let request = self
            .request(Method::GET, path, query)?
            .header(ACCEPT, "application/json");
        read_json(send(request).await?, BODY_MAX_BYTES).await
    }

    /// A body that is not JSON (a container log), read up to `max` bytes; the
    /// flag says it was cut there.
    pub async fn get_text(
        &self,
        path: &str,
        query: &[(&str, &str)],
        max: usize,
    ) -> Result<(String, bool), ClusterError> {
        let response = send(self.request(Method::GET, path, query)?).await?;
        let (bytes, cut) = read_capped(response, max).await?;
        Ok((String::from_utf8_lossy(&bytes).into_owned(), cut))
    }

    /// One change. `dry_run` asks the API to validate and admit it without
    /// storing anything.
    pub async fn write(
        &self,
        write: Write,
        path: &str,
        body: &Value,
        dry_run: bool,
    ) -> Result<Value, ClusterError> {
        let query: &[(&str, &str)] = if dry_run { &[("dryRun", "All")] } else { &[] };
        let request = self
            .request(write.method(), path, query)?
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, write.content_type())
            .body(body.to_string());
        read_json(send(request).await?, BODY_MAX_BYTES).await
    }
}

/// GET JSON from an observability backend: its own client, so the cluster
/// token is never in reach of it. An https URL may chain to the cluster's CA
/// or to the system roots.
pub async fn get_backend_json(
    target: &KubernetesTarget,
    url: Url,
    query: &[(&str, &str)],
    budget: Duration,
    max: usize,
) -> Result<Value, ClusterError> {
    let http = plain_builder()
        .tls_certs_merge(ca_bundle(target).await?)
        .build()
        .map_err(|_| ClusterError::Config("ca_file"))?;
    let request = http
        .get(url)
        .query(query)
        .header(ACCEPT, HeaderValue::from_static("application/json"))
        .timeout(budget);
    read_json(send(request).await?, max).await
}

fn plain_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
}

async fn ca_bundle(target: &KubernetesTarget) -> Result<Vec<Certificate>, ClusterError> {
    let pem = tokio::fs::read(&target.ca_file).await.ok();
    pem.and_then(|pem| parse_ca(&pem))
        .ok_or(ClusterError::Config("ca_file"))
}

/// The certificates of a PEM bundle; `None` when it holds none, which merged
/// would trust nothing but the system roots.
fn parse_ca(pem: &[u8]) -> Option<Vec<Certificate>> {
    let certs = Certificate::from_pem_bundle(pem).ok()?;
    (!certs.is_empty()).then_some(certs)
}

/// Whether every cluster call could trust `pem`. Building a client is what
/// reads the certificates themselves.
pub fn is_ca_bundle(pem: &[u8]) -> bool {
    parse_ca(pem).is_some_and(|certs| plain_builder().tls_certs_only(certs).build().is_ok())
}

/// Send, and turn a refusal into its typed error. The refusal's body is never
/// read: it can quote the object sent.
async fn send(request: RequestBuilder) -> Result<Response, ClusterError> {
    let response = request
        .send()
        .await
        .map_err(|err| ClusterError::from_transport(&err))?;
    let status = response.status();
    if status.is_success() {
        Ok(response)
    } else {
        Err(ClusterError::from_status(status.as_u16()))
    }
}

async fn read_json(response: Response, max: usize) -> Result<Value, ClusterError> {
    let (bytes, cut) = read_capped(response, max).await?;
    if cut {
        return Err(ClusterError::TooLarge);
    }
    serde_json::from_slice(&bytes).map_err(|_| ClusterError::Malformed)
}

/// At most `max` bytes of the body, and whether there was more.
async fn read_capped(mut response: Response, max: usize) -> Result<(Vec<u8>, bool), ClusterError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| ClusterError::from_transport(&err))?
    {
        let room = max - body.len();
        if chunk.len() > room {
            body.extend_from_slice(&chunk[..room]);
            return Ok((body, true));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, false))
}
