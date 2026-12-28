//! HTTPS to one cluster's API server, for one tool call.
//!
//! A client lives as long as the call it serves: the gateway's token is read
//! again each time, so a rotated one is in use at once. The API
//! server's certificate must chain to the configured CA, no redirect is
//! followed and no proxy from the environment is used, so the token reaches
//! that server only.

use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, CONTENT_TYPE};
use reqwest::{Method, RequestBuilder, Response};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use url::Url;

use crate::config::{Password, Server};

use super::ClusterError;
use super::body::{read_capped, read_json, read_whole};
use crate::exec::answer_memory::AnswerMemory;

/// Most bytes read from one API answer, or from all the pages of one list.
pub const BODY_MAX_BYTES: usize = 8 * 1024 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A list whose objects are their metadata and nothing else, from an API that
/// can answer one; the whole objects from any other.
const METADATA_LIST: &str =
    "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1,application/json";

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
        let http = plain_builder()
            .tls_certs_only(target.ca.clone())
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

    /// Ask for JSON, in the form `accept` names.
    async fn ask(
        &self,
        path: &str,
        query: &[(&str, &str)],
        accept: &'static str,
    ) -> Result<Response, ClusterError> {
        let request = self.request(Method::GET, path, query)?;
        send(request.header(ACCEPT, accept)).await
    }

    pub async fn get(&self, path: &str) -> Result<Value, ClusterError> {
        let response = self.ask(path, &[], "application/json").await?;
        read_json(response, BODY_MAX_BYTES, AnswerMemory::current().as_ref()).await
    }

    /// The text of one page of a list ([`super::Page`]), in at most `max`
    /// bytes. Charged to the call until its caller is done with it.
    pub async fn get_page(
        &self,
        path: &str,
        query: &[(&str, &str)],
        max: usize,
    ) -> Result<Vec<u8>, ClusterError> {
        let response = self.ask(path, query, "application/json").await?;
        read_whole(response, max, AnswerMemory::current().as_ref()).await
    }

    /// [`Self::get_page`] for the objects' metadata alone.
    pub async fn get_metadata_page(
        &self,
        path: &str,
        query: &[(&str, &str)],
        max: usize,
    ) -> Result<Vec<u8>, ClusterError> {
        let response = self.ask(path, query, METADATA_LIST).await?;
        read_whole(response, max, AnswerMemory::current().as_ref()).await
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
        let memory = AnswerMemory::current();
        let (bytes, cut) = read_capped(response, max, memory.as_ref()).await?;
        let text = String::from_utf8(bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        Ok((text, cut))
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
        read_json(send(request).await?, BODY_MAX_BYTES, None).await
    }
}

/// What every client here has in common: no redirect, no proxy.
pub(super) fn plain_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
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
