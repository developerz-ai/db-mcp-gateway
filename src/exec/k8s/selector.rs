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

/// `{namespace="<ns>",app="web"}`, with the gateway's own matchers `own`
/// between the two. `Err` names the matcher rule broken.
fn selector(namespace: &str, own: &[String], matchers: &[Matcher]) -> Result<String, &'static str> {
    if matchers.len() > MATCHERS_MAX {
        return Err("at most 20 `matchers`");
    }
    let mut out = format!("{{{NAMESPACE_LABEL}={}", quoted(namespace));
    for own in own {
        out.push(',');
        out.push_str(own);
    }
    for matcher in matchers {
        // A second namespace matcher could only narrow, but a caller that
        // sends one expects it to choose.
        if matcher.label == NAMESPACE_LABEL {
            return Err("`matchers` must not name `namespace`; pass the `namespace` argument");
        }
        if !is_label_name(&matcher.label) {
            return Err("a matcher `label` must match ^[a-zA-Z_][a-zA-Z0-9_]*$");
        }
        out.push(',');
        out.push_str(&matcher.label);
        out.push_str(matcher.op.as_str());
        out.push_str(&quoted(&matcher.value));
    }
    out.push('}');
    Ok(out)
}

/// The server's own cluster matcher, for a backend other clusters share; a
/// caller's matcher on its label could only restate or contradict it.
fn cluster_matcher(
    cluster: Option<&ClusterSelector>,
    matchers: &[Matcher],
) -> Result<Option<String>, &'static str> {
    let Some(cluster) = cluster else {
        return Ok(None);
    };
    if matchers.iter().any(|m| m.label == cluster.label) {
        return Err("`matchers` must not name the server's own cluster label");
    }
    Ok(Some(format!(
        "{}={}",
        cluster.label,
        quoted(&cluster.value)
    )))
}

/// A LogQL query: the selector, then line filters, which only ever drop lines.
/// `cluster` is the server's own label, for a Loki other clusters share.
pub fn log_query(
    namespace: &str,
    cluster: Option<&ClusterSelector>,
    matchers: &[Matcher],
    contains: &[String],
    excludes: &[String],
) -> Result<String, &'static str> {
    if contains.len() + excludes.len() > FILTERS_MAX {
        return Err("at most 20 `contains` and `excludes` together");
    }
    let own: Vec<String> = cluster_matcher(cluster, matchers)?.into_iter().collect();
    let mut query = selector(namespace, &own, matchers)?;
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
pub fn metric_query(namespace: &str, parts: MetricParts<'_>) -> Result<String, &'static str> {
    let others_out = format!("{EXPORTED_LABEL}=~{}", quoted(&format!("|{namespace}")));
    let valid = parts
        .metric
        .split(':')
        .all(|p| p.is_empty() || is_label_tail(p));
    if !valid || parts.metric.is_empty() || parts.metric.starts_with(|c: char| c.is_ascii_digit()) {
        return Err("`metric` must be a metric name");
    }
    if parts.by.len() > MATCHERS_MAX || !parts.by.iter().all(|label| is_label_name(label)) {
        return Err("`by` must list at most 20 label names");
    }
    let mut own = vec![others_out];
    own.extend(cluster_matcher(parts.cluster, parts.matchers)?);
    let mut query = format!(
        "{}{}",
        parts.metric,
        selector(namespace, &own, parts.matchers)?
    );
    if let Some(function) = parts.function {
        query = format!("{}({query}[{}s])", function.as_str(), parts.window_s);
    }
    match parts.aggregate {
        Some(aggregate) if parts.by.is_empty() => Ok(format!("{}({query})", aggregate.as_str())),
        Some(aggregate) => {
            let by = parts.by.join(", ");
            Ok(format!("{} by ({by}) ({query})", aggregate.as_str()))
        }
        None if parts.by.is_empty() => Ok(query),
        None => Err("`by` needs an `aggregate`"),
    }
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
