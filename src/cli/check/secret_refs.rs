//! What a config needs from outside itself at boot: every `${ENV:…}` and
//! `${FILE:…}` reference and cluster token file. A CI job without the secrets
//! can hold the list against what the deployment mounts, and see a missing
//! one before a pod does.

use db_mcp_gateway::config::{ConfigFile, Password, shown};
use serde::Serialize;

#[derive(Debug, PartialEq, Eq, Serialize)]
pub(super) struct SecretRef {
    /// Where the config uses it: `servers[prod].databases[app].password`.
    used_by: String,
    #[serde(flatten)]
    source: Source,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Source {
    Env(String),
    File(String),
}

/// In file order. A literal password needs nothing from outside, and a secret
/// backend is refused at boot as not implemented.
pub(super) fn collect(config: &ConfigFile) -> Vec<SecretRef> {
    let mut refs = Vec::new();
    let mut add = |used_by: String, password: &Password| {
        let source = match password {
            Password::EnvVar(name) => Source::Env(shown(name).to_owned()),
            Password::File(path) => Source::File(shown(&path.to_string_lossy()).to_owned()),
            Password::Literal(_) | Password::SecretBackend { .. } => return,
        };
        refs.push(SecretRef { used_by, source });
    };
    for server in &config.servers {
        for db in &server.databases {
            let at = format!("servers[{}].databases[{}]", server.name, db.name);
            add(format!("{at}.password"), &db.password);
            if let Some(password) = &db.write_password {
                add(format!("{at}.write_password"), password);
            }
        }
        if let Some(cluster) = &server.kubernetes {
            add(
                format!("servers[{}].kubernetes.token_file", server.name),
                &Password::File(cluster.token_file.clone()),
            );
        }
    }
    for (at, account) in config.service_accounts.iter().enumerate() {
        let label = account.label(at);
        for (index, token) in account.tokens.iter().enumerate() {
            add(format!("service_accounts[{label}].tokens[{index}]"), token);
        }
    }
    refs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whatever boot would fail to resolve is on the list: the two walk the
    /// config separately, so a new kind of reference must reach both.
    #[test]
    fn the_list_holds_every_reference_boot_resolves() {
        // Validation reads the CA certificate, so it has to be a real one.
        let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
        let config = ConfigFile::from_yaml_str(&format!(
            "servers:
  - name: pg
    kind: postgres
    host: db.internal
    databases:
      - name: app
        role: ro
        password: ${{ENV:CHECK_REFS_UNSET_RO}}
        write_role: rw
        write_password: ${{FILE:/nonexistent/rw}}
      - {{ name: plain, role: ro, password: literal }}
  - name: k8s
    kind: kubernetes
    host: k8s.internal
    kubernetes: {{ ca_file: {ca}, token_file: /nonexistent/token }}
permissions:
  - group: bots
    grants: []
service_accounts:
  - {{ name: bot, group: bots, token: '${{ENV:CHECK_REFS_UNSET_BOT}}' }}
"
        ))
        .unwrap();
        let refs = collect(&config);
        let unresolved = config.secret_errors();
        assert_eq!(refs.len(), 4, "{refs:?}");
        assert_eq!(refs.len(), unresolved.len(), "{refs:?} {unresolved:?}");
        for (listed, failed) in refs.iter().zip(&unresolved) {
            let failed = failed.to_string();
            assert!(failed.starts_with(&listed.used_by), "{listed:?} {failed}");
        }
        assert_eq!(refs[1].source, Source::File("/nonexistent/rw".to_owned()));
    }
}
