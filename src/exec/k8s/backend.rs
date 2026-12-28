//! Loki and Prometheus over HTTP(S), for one tool call: a client of their own,
//! so the cluster token is never in reach of them. An https URL may chain to
//! the cluster's CA or to the system roots.
//!
//! A query is the caller's text, so why it was refused has to reach the
//! caller; the backend's own words must not, since they can quote series the
//! query read or a proxy's page. [`fault_of`] reads the refusal and picks one
//! of the gateway's own sentences.

use std::fmt;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, HeaderMap, HeaderValue};
use serde_json::Value;
use url::Url;

use crate::config::KubernetesTarget;

use super::ClusterError;
use super::body::{read_capped, read_json};
use super::client::plain_builder;
use crate::exec::answer_memory::AnswerMemory;

/// Whose data a request is for, to a Loki or a Prometheus API with tenants.
const TENANT_HEADER: &str = "x-scope-orgid";
/// Of a refusal, as much as [`fault_of`] needs: it says why at the start.
const REFUSAL_MAX_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// 400 / 422: the query, not the way to the backend.
    #[error("{0}")]
    Query(QueryFault),
    #[error(transparent)]
    Failed(#[from] ClusterError),
}

/// Why a query was refused, as far as the gateway can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryFault {
    /// It does not parse; the line and column, where the backend named them.
    Syntax(Option<(u32, u32)>),
    Regex,
    /// Every matcher of a selector would also match an absent label.
    EmptySelector,
    Range,
    Lines,
    /// More series, samples, points or bytes than one query may read.
    TooMuch,
    Unknown,
}

impl fmt::Display for QueryFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax(Some((line, column))) => {
                return write!(f, "it does not parse at line {line}, column {column}");
            }
            Self::Syntax(None) => "it does not parse",
            Self::Regex => {
                "a regular expression in it is not valid RE2 (a value of a `=~` or `!~` matcher)"
            }
            Self::EmptySelector => {
                "a selector needs one matcher that an absent label does not match, e.g. \
                 `namespace=~\".+\"`"
            }
            Self::Range => "its range reaches further back than the backend allows",
            Self::Lines => "`limit` is more lines than the backend gives",
            Self::TooMuch => {
                "it reads more than the backend allows in one query; add matchers, aggregate or \
                 shorten the range"
            }
            Self::Unknown => "the backend calls it invalid and gives no reason the gateway knows",
        })
    }
}

#[derive(Debug)]
pub struct Backend {
    http: reqwest::Client,
    base: Url,
    deadline: Instant,
}

impl Backend {
    /// Every request of the call shares `budget`, and is for `tenant` where
    /// the operator set one.
    pub async fn open(
        target: &KubernetesTarget,
        base: &Url,
        tenant: Option<&str>,
        budget: Duration,
    ) -> Result<Self, ClusterError> {
        let deadline = Instant::now() + budget;
        Ok(Self {
            http: client(target, base, tenant).await?,
            base: base.clone(),
            deadline,
        })
    }

    /// The JSON at `path` under the base URL, in at most `max` bytes. Dropping
    /// the call closes the connection, on which both backends stop the query.
    pub async fn get(
        &self,
        path: &str,
        query: &[(&str, &str)],
        max: usize,
    ) -> Result<Value, BackendError> {
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ClusterError::Timeout.into());
        }
        let request = self
            .http
            .get(endpoint(&self.base, path))
            .query(query)
            .header(ACCEPT, HeaderValue::from_static("application/json"))
            .timeout(left);
        let response = request
            .send()
            .await
            .map_err(|err| ClusterError::from_transport(&err))?;
        let memory = AnswerMemory::current();
        match response.status().as_u16() {
            200..300 => Ok(read_json(response, max, memory.as_ref()).await?),
            400 | 422 => {
                let refusal = read_capped(response, REFUSAL_MAX_BYTES, memory.as_ref());
                let (body, _) = refusal.await?;
                Err(BackendError::Query(fault_of(&String::from_utf8_lossy(
                    &body,
                ))))
            }
            503 => {
                let refusal = read_capped(response, REFUSAL_MAX_BYTES, memory.as_ref());
                let (body, _) = refusal.await?;
                Err(if is_query_timeout(&body) {
                    ClusterError::Timeout.into()
                } else {
                    ClusterError::from_status(503).into()
                })
            }
            status => Err(ClusterError::from_status(status).into()),
        }
    }
}

/// Whether a 503 is Prometheus' own `--query.timeout`, which the same query
/// runs into again, and not a server that is starting or gone.
fn is_query_timeout(refusal: &[u8]) -> bool {
    serde_json::from_slice::<Value>(refusal).is_ok_and(|said| said["errorType"] == "timeout")
}

/// The system roots are files, read anew for each client: off the async
/// workers, and not at all for a URL without TLS, from which no redirect leads
/// to one with it. The client itself carries the tenant, so no request can be
/// sent without it.
async fn client(
    target: &KubernetesTarget,
    base: &Url,
    tenant: Option<&str>,
) -> Result<reqwest::Client, ClusterError> {
    let mut headers = HeaderMap::new();
    if let Some(tenant) = tenant {
        let tenant = HeaderValue::from_str(tenant).map_err(|_| ClusterError::Config("tenant"))?;
        headers.insert(TENANT_HEADER, tenant);
    }
    let builder = plain_builder().default_headers(headers);
    let unusable = ClusterError::Config("ca_file");
    let ca = target.ca.clone();
    let built = if base.scheme() == "https" {
        tokio::task::spawn_blocking(move || builder.tls_certs_merge(ca).build())
            .await
            .map_err(|_| unusable)?
    } else {
        builder.tls_certs_only(ca).build()
    };
    built.map_err(|_| unusable)
}

/// `path` under `base`, whose own path prefix is kept.
fn endpoint(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    url.set_path(&format!("{}/{path}", base.path().trim_end_matches('/')));
    url
}

/// What each says, in Loki 3 and Prometheus 2 and 3. A regular expression and
/// an empty selector are parse errors too, so they come first. Read up to its
/// first brace only: there it starts to quote a series, whose labels can hold
/// any of these phrases. Prometheus' JSON is searched as text, since a long one
/// comes without its end.
fn fault_of(refusal: &str) -> QueryFault {
    let json = refusal.trim_start().starts_with('{');
    let said = json.then(|| error_field(refusal)).flatten();
    let refusal = said
        .unwrap_or(refusal)
        .split('{')
        .next()
        .unwrap_or_default();
    let says = |phrases: &[&str]| phrases.iter().any(|phrase| refusal.contains(phrase));
    if says(&["error parsing regexp"]) {
        QueryFault::Regex
    } else if says(&["empty-compatible value", "one non-empty matcher"]) {
        QueryFault::EmptySelector
    } else if says(&["parse error"]) {
        QueryFault::Syntax(place(refusal))
    } else if says(&["query time range exceeds", "max_query_lookback"]) {
        QueryFault::Range
    } else if says(&["max entries limit"]) {
        QueryFault::Lines
    } else if says(&[
        "maximum of series",
        "maximum number of series",
        "too many bytes",
        "too many samples",
        "exceeded maximum resolution",
    ]) {
        QueryFault::TooMuch
    } else {
        QueryFault::Unknown
    }
}

/// The text of the `error` field, up to wherever `json` ends.
fn error_field(json: &str) -> Option<&str> {
    json.match_indices(r#""error""#).find_map(|(at, key)| {
        let value = json[at + key.len()..].trim_start().strip_prefix(':')?;
        value.trim_start().strip_prefix('"')
    })
}

/// `parse error at line 1, col 17: …` or `…: 1:17: parse error: …`.
fn place(refusal: &str) -> Option<(u32, u32)> {
    if let Some((_, rest)) = refusal.split_once("parse error at line ") {
        let (line, rest) = rest.split_once(", col ")?;
        let (column, _) = rest.split_once(':')?;
        return Some((line.parse().ok()?, column.parse().ok()?));
    }
    let (before, _) = refusal.split_once(": parse error")?;
    let (line, column) = before.rsplit(' ').next()?.split_once(':')?;
    Some((line.parse().ok()?, column.parse().ok()?))
}

#[cfg(test)]
#[path = "backend_tests.rs"]
mod tests;
