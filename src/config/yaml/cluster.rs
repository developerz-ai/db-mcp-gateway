//! `kind: kubernetes` servers and the three actions only a named grant holds
//! (`cluster_read`, `cluster_act`, `mint`). A wildcard never reaches them, so
//! one written here is a boot error rather than a grant that silently does
//! nothing.

use std::collections::BTreeMap;

use crate::config::schema::{
    ClusterSelector, Grant, GrantScope, KubernetesTarget, Server, ServerKind, Subject,
};
use crate::config::shown::Name;
use crate::exec::k8s::name::{is_label, is_subdomain};

use super::ConfigFileError;
use super::faults::{Faults, Place};

/// The longest tenant id Loki and Mimir take.
const TENANT_MAX_BYTES: usize = 150;

pub(super) fn validate_kubernetes(server: &Server) -> Result<(), ConfigFileError> {
    let Some(target) = &server.kubernetes else {
        return Ok(());
    };
    let fail = |what: String| {
        Err(invalid(format!(
            "kubernetes server {}: {what}",
            Name(&server.name)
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
    if let Some(what) = bad_tenant(target).or_else(|| bad_reference(target)) {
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

/// Servers that share a Loki or a Prometheus are judged together: each needs
/// a selector there, all on one label, each with a value of its own. A
/// namespace alone would read every cluster's pods of that name, and two equal
/// values would read each other's. A tenant does not stand in for one: a Loki
/// without them and a plain Prometheus ignore it, which nobody can see here.
pub(super) fn validate_shared_backends(servers: &[Server], faults: &mut Faults) {
    let mut groups: BTreeMap<(&'static str, String), Vec<Member<'_>>> = BTreeMap::new();
    for (index, server) in servers.iter().enumerate() {
        let Some(target) = &server.kubernetes else {
            continue;
        };
        for (field, url, selector) in backends(target) {
            if let Some(url) = url {
                let endpoint = url.as_str().trim_end_matches('/').to_owned();
                let group = groups.entry((field, endpoint)).or_default();
                group.push((index, selector));
            }
        }
    }
    for ((field, _), members) in groups {
        let [(first, _), _, ..] = members.as_slice() else {
            continue;
        };
        let Some(what) = shared_fault(&members) else {
            continue;
        };
        let names: Vec<String> = members
            .iter()
            .map(|(index, _)| Name(&servers[*index].name).to_string())
            .collect();
        let shared = invalid(format!(
            "kubernetes servers {} share one `{field}_url`: {what}; give each a \
             `{field}_selector` on one common label with a value of its own; a `{field}_tenant` does \
             not replace it, since a backend that keeps no tenants apart ignores the header",
            names.join(", ")
        ));
        faults.add(Place::Server(*first), shared);
    }
}

/// One server on a shared backend: its index and its selector there.
type Member<'a> = (usize, Option<&'a ClusterSelector>);

/// What is wrong with the selectors of servers that share one backend.
fn shared_fault(members: &[Member<'_>]) -> Option<&'static str> {
    let mut selectors = Vec::with_capacity(members.len());
    for (_, selector) in members {
        let Some(selector) = selector else {
            return Some("not every one has a selector");
        };
        selectors.push(*selector);
    }
    let label = &selectors[0].label;
    if selectors.iter().any(|selector| &selector.label != label) {
        return Some("their selectors name different labels");
    }
    let mut values: Vec<&str> = selectors.iter().map(|s| s.value.as_str()).collect();
    values.sort_unstable();
    let distinct = values.windows(2).all(|pair| pair[0] != pair[1]);
    (!distinct).then_some("two of them have the same selector value")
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

/// What is wrong with a tenant, by the rules Loki and Mimir share. The value is
/// not echoed: nobody can tell what was pasted there.
fn bad_tenant(target: &KubernetesTarget) -> Option<String> {
    let tenants = [
        ("loki", &target.loki_url, &target.loki_tenant),
        (
            "prometheus",
            &target.prometheus_url,
            &target.prometheus_tenant,
        ),
    ];
    tenants.into_iter().find_map(|(field, url, tenant)| {
        let tenant = tenant.as_deref()?;
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"!-_.*'()".contains(&b);
        let is_id = (1..=TENANT_MAX_BYTES).contains(&tenant.len())
            && tenant.bytes().all(allowed)
            && !matches!(tenant, "." | "..");
        let why = if url.is_none() {
            return Some(format!("`{field}_tenant` needs a `{field}_url`"));
        } else if tenant.contains('|') {
            "must name one tenant: `|` reads several at once, and one server is one cluster, so a \
             grant on it would reach the others' data"
        } else if !is_id {
            "must be 1 to 150 letters, digits and `!-_.*'()`, and not `.` or `..`"
        } else {
            return None;
        };
        Some(format!("`{field}_tenant` {why}"))
    })
}

/// The first `job_run` or `mint_service_accounts` name that no object could
/// have, by its place: the value failed its own shape check.
fn bad_reference(target: &KubernetesTarget) -> Option<String> {
    let jobs = target.job_run.iter().enumerate().map(|(at, job)| {
        let entry = format!("job_run[{at}]");
        (
            entry,
            ("namespace", &job.namespace),
            ("cronjob", &job.cronjob),
        )
    });
    let accounts = target.mint_service_accounts.iter().enumerate();
    let accounts = accounts.map(|(at, sa)| {
        let entry = format!("mint_service_accounts[{at}]");
        (entry, ("namespace", &sa.namespace), ("name", &sa.name))
    });
    jobs.chain(accounts)
        .find_map(|(entry, (key, namespace), (name_key, name))| {
            if !is_label(namespace) {
                return Some(format!("`{entry}.{key}` is not a namespace name"));
            }
            (!is_subdomain(name)).then(|| format!("`{entry}.{name_key}` is not an object name"))
        })
}

/// One grant of an action [`Action::is_named_only`] covers. `servers` is `None`
/// for an expired one, whose cluster may be gone.
pub(super) fn validate_named_grant(
    subject: &Subject,
    grant: &Grant,
    servers: Option<&[Server]>,
) -> Result<(), ConfigFileError> {
    let action = grant.action.as_str();
    let fail = |what: String| {
        Err(invalid(format!(
            "permission {subject} `{action}` grant {what}"
        )))
    };
    if grant.server.trim().is_empty() || grant.server == "*" {
        return fail("must name one server; a wildcard never covers it".into());
    }
    if let Some(servers) = servers {
        let Some(server) = servers.iter().find(|s| s.name == grant.server) else {
            return fail(format!("names unknown server {}", Name(&grant.server)));
        };
        if server.kind != ServerKind::Kubernetes {
            return fail(format!(
                "on {} is refused: the action applies to kubernetes servers only",
                Name(&server.name)
            ));
        }
    }
    if !grant.except.is_empty() {
        return fail("does not take `except:`".into());
    }
    let Some(scope) = &grant.scope else {
        return fail(format!(
            "on {} needs a `scope:` (`cluster_wide` or `{{ namespaces: [..] }}`)",
            Name(&grant.server)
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
            "permission {subject} `{action}` grant on {} sets `scope:`, which only \
             `cluster_read`, `cluster_act` and `mint` take",
            Name(&grant.server)
        )));
    }
    let on_cluster = servers
        .iter()
        .any(|s| s.name == grant.server && s.kind == ServerKind::Kubernetes);
    if on_cluster {
        return Err(invalid(format!(
            "permission {subject} grants `{action}` on kubernetes server {}, which has no \
             databases",
            Name(&grant.server)
        )));
    }
    Ok(())
}

fn invalid(message: String) -> ConfigFileError {
    ConfigFileError::Invalid(message)
}
