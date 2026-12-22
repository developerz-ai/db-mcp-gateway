//! Confined Loki and Prometheus queries.
//!
//! Neither backend knows the caller's grant, so a query from a caller capped
//! to a namespace must be one that cannot read outside it. Proving that of
//! text somebody else wrote means parsing two query languages exactly as two
//! servers do. The gateway writes the query instead: the caller gives the
//! parts (a metric, matchers, a text to find), every part is checked or
//! quoted, and the one selector in the result carries the namespace. Free
//! query text is for `cluster_wide` grants only.

use serde::Deserialize;

use crate::config::ClusterSelector;

/// The label both backends carry the pod's namespace in.
const NAMESPACE_LABEL: &str = "namespace";
/// Where Prometheus keeps the `namespace` a target itself reported, when the
/// scrape sets its own. An exporter that reports on the whole cluster lives in
/// one namespace and names the others here.
const EXPORTED_LABEL: &str = "exported_namespace";

const MATCHERS_MAX: usize = 20;
const FILTERS_MAX: usize = 20;
/// A Kubernetes label key: a prefix of 253 bytes, `/`, a name of 63.
const LABEL_KEY_MAX_BYTES: usize = 317;

/// `label op value`, e.g. `{"label": "app", "op": "=", "value": "web"}`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    pub label: String,
    #[serde(default)]
    pub op: MatchOp,
    pub value: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
pub enum MatchOp {
    #[default]
    #[serde(rename = "=")]
    Equal,
    #[serde(rename = "!=")]
    NotEqual,
    #[serde(rename = "=~")]
    Regex,
    #[serde(rename = "!~")]
    NotRegex,
}

impl MatchOp {
    fn as_str(self) -> &'static str {
        match self {
            Self::Equal => "=",
            Self::NotEqual => "!=",
            Self::Regex => "=~",
            Self::NotRegex => "!~",
        }
    }
}

impl Matcher {
    /// Whether it says `label="value"` and nothing else.
    fn is(&self, label: &str, value: &str) -> bool {
        self.label == label && matches!(self.op, MatchOp::Equal) && self.value == value
    }
}

/// `{namespace="<ns>",cluster="<own>",app="web"}`: the gateway's own matchers
/// first, then the caller's. `cluster` is the server's own label, for a
/// backend other clusters share. `Err` says which matcher to change, and how.
fn selector(
    namespace: &str,
    others_out: Option<String>,
    cluster: Option<&ClusterSelector>,
    matchers: &[Matcher],
) -> Result<String, String> {
    if matchers.len() > MATCHERS_MAX {
        return Err(format!(
            "at most {MATCHERS_MAX} `matchers`; join the values of one label with `=~`, e.g. \
             `web|api`"
        ));
    }
    let mut parts = vec![format!("{NAMESPACE_LABEL}={}", quoted(namespace))];
    parts.extend(others_out);
    parts.extend(cluster.map(|own| format!("{}={}", own.label, quoted(&own.value))));
    for matcher in matchers {
        // Said again, the gateway's own two change nothing. Anything else on
        // their labels could only contradict them, while a caller that sends
        // it expects it to choose.
        if matcher.is(NAMESPACE_LABEL, namespace)
            || cluster.is_some_and(|own| matcher.is(&own.label, &own.value))
        {
            continue;
        }
        if matcher.label == NAMESPACE_LABEL {
            return Err(
                "`matchers` must not name `namespace`: the `namespace` argument already does, \
                 one namespace a call; drop that matcher"
                    .into(),
            );
        }
        if cluster.is_some_and(|own| own.label == matcher.label) {
            return Err(format!(
                "`matchers` must not name `{}`: the gateway sets it to this server's own cluster; \
                 drop that matcher",
                matcher.label
            ));
        }
        if !is_label_name(&matcher.label) {
            return Err(not_a_label(&matcher.label));
        }
        parts.push(format!(
            "{}{}{}",
            matcher.label,
            matcher.op.as_str(),
            quoted(&matcher.value)
        ));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

/// What is wrong with `label`, and, for a Kubernetes label key, the name the
/// usual scrape configs store it under.
fn not_a_label(label: &str) -> String {
    let mut message =
        "a `matchers` label holds letters, digits and `_`, and starts with no digit, \
                       e.g. `app`"
            .to_owned();
    let is_key = |b: u8| b.is_ascii_alphanumeric() || b"_./-".contains(&b);
    if label.len() <= LABEL_KEY_MAX_BYTES && label.bytes().all(is_key) {
        let stored = label.replace(['.', '/', '-'], "_");
        if is_label_name(&stored) {
            message.push_str(&format!("; `{stored}` may be the one you mean"));
        }
    }
    message
}

/// A LogQL query: the selector, then line filters, which only ever drop lines.
/// `cluster` is the server's own label, for a Loki other clusters share.
pub fn log_query(
    namespace: &str,
    cluster: Option<&ClusterSelector>,
    matchers: &[Matcher],
    contains: &[String],
    excludes: &[String],
) -> Result<String, String> {
    if contains.len() + excludes.len() > FILTERS_MAX {
        return Err(format!(
            "at most {FILTERS_MAX} `contains` and `excludes` together"
        ));
    }
    let mut query = selector(namespace, None, cluster, matchers)?;
    for (op, texts) in [("|=", contains), ("!=", excludes)] {
        for text in texts {
            query.push_str(&format!(" {op} {}", quoted(text)));
        }
    }
    Ok(query)
}

/// A function over a range of one metric, and how to combine the series.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RangeFunction {
    Rate,
    Increase,
    AvgOverTime,
    MaxOverTime,
    MinOverTime,
}

impl RangeFunction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rate => "rate",
            Self::Increase => "increase",
            Self::AvgOverTime => "avg_over_time",
            Self::MaxOverTime => "max_over_time",
            Self::MinOverTime => "min_over_time",
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Aggregate {
    Sum,
    Avg,
    Max,
    Min,
    Count,
}

impl Aggregate {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sum => "sum",
            Self::Avg => "avg",
            Self::Max => "max",
            Self::Min => "min",
            Self::Count => "count",
        }
    }
}

/// The parts of a confined PromQL query.
#[derive(Debug, Clone, Copy)]
pub struct MetricParts<'a> {
    pub metric: &'a str,
    pub matchers: &'a [Matcher],
    pub function: Option<RangeFunction>,
    /// Seconds each point of `function` looks back over.
    pub window_s: u32,
    pub aggregate: Option<Aggregate>,
    pub by: &'a [String],
    /// The server's own label, for a Prometheus other clusters share.
    pub cluster: Option<&'a ClusterSelector>,
}

/// `sum by (pod) (rate(metric{namespace="ns",exported_namespace=~"|ns"}[300s]))`:
/// a series that says it is about another namespace is left out.
pub fn metric_query(namespace: &str, parts: MetricParts<'_>) -> Result<String, String> {
    if !is_metric_name(parts.metric) {
        return Err(
            "`metric` is one bare name, e.g. `container_memory_working_set_bytes`: labels go in \
             `matchers`, a function in `function`, an aggregation in `aggregate`"
                .into(),
        );
    }
    if parts.by.len() > MATCHERS_MAX || !parts.by.iter().all(|label| is_label_name(label)) {
        return Err(format!(
            "`by` lists at most {MATCHERS_MAX} label names, e.g. [\"pod\"]"
        ));
    }
    if parts.aggregate.is_none() && !parts.by.is_empty() {
        return Err(
            "`by` needs an `aggregate` to group, e.g. \"aggregate\": \"sum\", \"by\": [\"pod\"]"
                .into(),
        );
    }
    let others_out = format!("{EXPORTED_LABEL}=~{}", quoted(&format!("|{namespace}")));
    let selected = selector(namespace, Some(others_out), parts.cluster, parts.matchers)?;
    let mut query = format!("{}{selected}", parts.metric);
    if let Some(function) = parts.function {
        query = format!("{}({query}[{}s])", function.as_str(), parts.window_s);
    }
    Ok(match parts.aggregate {
        None => query,
        Some(aggregate) if parts.by.is_empty() => format!("{}({query})", aggregate.as_str()),
        Some(aggregate) => {
            let by = parts.by.join(", ");
            format!("{} by ({by}) ({query})", aggregate.as_str())
        }
    })
}

/// `[a-zA-Z_:][a-zA-Z0-9_:]*`.
fn is_metric_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.split(':')
            .all(|part| part.is_empty() || is_label_tail(part))
}

fn is_label_name(s: &str) -> bool {
    is_label_tail(s) && !s.starts_with(|c: char| c.is_ascii_digit())
}

fn is_label_tail(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// A double-quoted string both languages read back as `text`: they unescape
/// as Go does. Argument checking already refused control characters other
/// than tab and line breaks; any left is dropped rather than trusted.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
#[path = "selector_tests.rs"]
mod tests;
