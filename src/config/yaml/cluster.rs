//! `kind: kubernetes` servers and the three actions only a named grant holds
//! (`cluster_read`, `cluster_act`, `mint`). A wildcard never reaches them, so
//! one written here is a boot error rather than a grant that silently does
//! nothing.

use crate::config::schema::{
    ClusterSelector, Grant, GrantScope, KubernetesTarget, Server, ServerKind, Subject,
};
use crate::exec::k8s::name::{is_label, is_subdomain};

use super::ConfigFileError;

pub(super) fn validate_kubernetes(server: &Server) -> Result<(), ConfigFileError> {
    let Some(target) = &server.kubernetes else {
        return Ok(());
    };
    let fail = |what: String| {
        Err(invalid(format!(
            "kubernetes server `{}`: {what}",
            server.name
        )))
    };
    if crate::exec::k8s::base_url(server).is_err() {
        return fail("`host` must be a bare host name or address".into());
    }
    for (field, url) in [
        ("loki_url", &target.loki_url),
        ("prometheus_url", &target.prometheus_url),
    ] {
        // The value is not echoed: it may carry the credential it must not.
        if url.as_ref().is_some_and(|url| !is_plain_base(url)) {
            return fail(format!(
                "`{field}` must be an http(s) URL without credentials, query or fragment"
            ));
        }
    }
    if let Some(what) = bad_reference(target) {
        return fail(what);
    }
    for (field, url, selector) in backends(target) {
        let Some(selector) = selector else {
            continue;
        };
        if url.is_none() {
            return fail(format!("`{field}_selector` needs a `{field}_url`"));
        }
        // `namespace` and `exported_namespace` are the caller's to choose;
        // the value must select.
        let reserved = ["namespace", "exported_namespace"].contains(&selector.label.as_str());
        if !is_logql_label(&selector.label) || reserved {
            return fail(format!(
                "`{field}_selector.label` must be a label name other than `namespace`"
            ));
        }
        if selector.value.is_empty() {
            return fail(format!("`{field}_selector.value` must not be empty"));
        }
    }
    Ok(())
}

/// Each backend of a cluster: its name, URL and selector.
fn backends(
    target: &KubernetesTarget,
) -> [(&'static str, Option<&url::Url>, Option<&ClusterSelector>); 2] {
    [
        (
            "loki",
            target.loki_url.as_ref(),
            target.loki_selector.as_ref(),
        ),
        (
            "prometheus",
            target.prometheus_url.as_ref(),
            target.prometheus_selector.as_ref(),
        ),
    ]
}

/// Servers that share a Loki or a Prometheus each need a selector there, each
/// its own: a namespace alone would read every cluster's pods of that name.
pub(super) fn validate_shared_backends(servers: &[Server]) -> Vec<ConfigFileError> {
    let mut errors = Vec::new();
    for backend in 0..2 {
        let users: Vec<(&str, &'static str, String, Option<&ClusterSelector>)> = servers
            .iter()
            .filter_map(|server| {
                let (field, url, selector) = backends(server.kubernetes.as_ref()?)[backend];
                let endpoint = url?.as_str().trim_end_matches('/').to_owned();
                Some((server.name.as_str(), field, endpoint, selector))
            })
            .collect();
        for (at, (name, field, endpoint, selector)) in users.iter().enumerate() {
            let shared = users
                .iter()
                .enumerate()
                .find_map(|(other, user)| (other != at && user.2 == *endpoint).then_some(user));
            let Some((other, _, _, theirs)) = shared else {
                continue;
            };
            let message = match (selector, theirs) {
                (None, _) => format!("shares its `{field}_url` with"),
                (Some(mine), Some(theirs)) if mine == theirs => {
                    format!("has the same `{field}_selector` as")
                }
                _ => continue,
            };
            errors.push(invalid(format!(
                "kubernetes server `{name}` {message} `{other}`: give each its own \
                 `{field}_selector`"
            )));
        }
    }
    errors
}

/// A Prometheus and Loki label name: `[a-zA-Z_][a-zA-Z0-9_]*`.
fn is_logql_label(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_plain_base(url: &url::Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn bad_reference(target: &KubernetesTarget) -> Option<String> {
    let jobs = target.job_run.iter();
    let namespaces = jobs
        .map(|job| &job.namespace)
        .chain(target.mint_service_accounts.iter().map(|sa| &sa.namespace));
    let names = target
        .job_run
        .iter()
        .map(|job| &job.cronjob)
        .chain(target.mint_service_accounts.iter().map(|sa| &sa.name));
    namespaces
        .filter(|ns| !is_label(ns))
        .map(|ns| format!("`{ns}` is not a namespace name"))
        .chain(
            names
                .filter(|name| !is_subdomain(name))
                .map(|name| format!("`{name}` is not an object name")),
        )
        .next()
}

/// One grant of an action [`Action::is_named_only`] covers.
pub(super) fn validate_named_grant(
    subject: &Subject,
    grant: &Grant,
    servers: &[Server],
) -> Result<(), ConfigFileError> {
    let action = grant.action.as_str();
    let fail = |what: String| {
        Err(invalid(format!(
            "permission {subject} `{action}` grant {what}"
        )))
    };
    if grant.server == "*" {
        return fail("must name one server; a wildcard never covers it".into());
    }
    let Some(server) = servers.iter().find(|s| s.name == grant.server) else {
        return fail(format!("names unknown server `{}`", grant.server));
    };
    if server.kind != ServerKind::Kubernetes {
        return fail(format!(
            "on `{}` is refused: the action applies to kubernetes servers only",
            server.name
        ));
    }
    if !grant.except.is_empty() {
        return fail("does not take `except:`".into());
    }
    let Some(scope) = &grant.scope else {
        return fail(format!(
            "on `{}` needs a `scope:` (`cluster_wide` or `{{ namespaces: [..] }}`)",
            server.name
        ));
    };
    if !grant.database.is_empty() {
        return fail("on a kubernetes server does not take `database:`; use `scope:`".into());
    }
    match scope {
        GrantScope::Namespaces(names)
            if names.is_empty() || !names.iter().all(|name| is_label(name)) =>
        {
            fail("needs `scope.namespaces` to list namespace names".into())
        }
        GrantScope::ClusterWide | GrantScope::Namespaces(_) => Ok(()),
    }
}

/// The other direction: a database action with a `scope:`, or one aimed at a
/// cluster, would read as a grant and give nothing.
pub(super) fn validate_database_grant(
    subject: &Subject,
    grant: &Grant,
    servers: &[Server],
) -> Result<(), ConfigFileError> {
    let action = grant.action.as_str();
    if grant.scope.is_some() {
        return Err(invalid(format!(
            "permission {subject} `{action}` grant on `{}` sets `scope:`, which only \
             `cluster_read`, `cluster_act` and `mint` take",
            grant.server
        )));
    }
    let on_cluster = servers
        .iter()
        .any(|s| s.name == grant.server && s.kind == ServerKind::Kubernetes);
    if on_cluster {
        return Err(invalid(format!(
            "permission {subject} grants `{action}` on kubernetes server `{}`, which has no \
             databases",
            grant.server
        )));
    }
    Ok(())
}

fn invalid(message: String) -> ConfigFileError {
    ConfigFileError::Invalid(message)
}
