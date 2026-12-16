//! `kind: kubernetes` servers and the three actions only a named grant holds
//! (`cluster_read`, `cluster_act`, `mint`). A wildcard never reaches them, so
//! one written here is a boot error rather than a grant that silently does
//! nothing.

use crate::config::schema::{
    ExecRule, Grant, GrantScope, KubernetesTarget, Server, ServerKind, Subject,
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
    if let Err(source) = std::fs::metadata(&target.ca_file) {
        let path = target.ca_file.display();
        return fail(format!("`ca_file` `{path}` is not readable: {source}"));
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
    for rule in &target.exec {
        if let Some(what) = bad_exec_rule(rule) {
            return fail(format!("`exec` for namespace `{}` {what}", rule.namespace));
        }
    }
    Ok(())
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
    let namespaces = std::iter::once(&target.argocd_namespace)
        .chain(target.exec.iter().map(|rule| &rule.namespace))
        .chain(target.job_run.iter().map(|job| &job.namespace))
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

fn bad_exec_rule(rule: &ExecRule) -> Option<&'static str> {
    match (rule.any_command, rule.commands.is_empty()) {
        (true, false) => Some("sets both `commands` and `any_command`; pick one"),
        (false, true) => Some("allows nothing; list `commands` or set `any_command: true`"),
        (false, false) if rule.commands.iter().any(|argv| argv.is_empty()) => {
            Some("has an empty command")
        }
        _ => None,
    }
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
