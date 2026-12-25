//! Which `tools/list` a caller is answered, from who it is and its YAML grants.

use chrono::Utc;

use super::*;
use crate::auth::SessionId;
use crate::config::{Action, Constraints, Grant};

/// `prod` mixes a writable and a read-only database, every `lab` database is
/// writable, `docs` is an engine the gateway never writes to.
const YAML: &str = r#"
servers:
  - name: prod
    kind: postgres
    description: Prod
    host: prod.db.internal
    databases:
      - { name: app, role: ro, password: pw }
      - { name: sandbox, role: ro, password: pw, write_role: rw, write_password: pw }
  - name: lab
    kind: postgres
    description: Lab
    host: lab.db.internal
    databases:
      - { name: one, role: ro, password: pw, write_role: rw, write_password: pw }
      - { name: two, role: ro, password: pw, write_role: rw, write_password: pw }
  - name: docs
    kind: mongo
    description: Documents
    host: docs.db.internal
    databases:
      - { name: content, role: ro, password: pw }

permissions:
  - group: readers
    grants:
      - { server: "*", database: "*", action: query_read }
      - { server: prod, database: app, action: history_read }
  - group: sandbox-writers
    grants:
      - { server: prod, database: sandbox, action: query_write }
  - group: lab-writers
    grants:
      - { server: lab, database: "*", action: query_write }
"#;

fn config() -> ConfigFile {
    ConfigFile::from_yaml_str(YAML).expect("yaml parses")
}

/// Whether `groups` as `kind` is answered the very list every caller got
/// before hints followed the caller.
fn mutating_under(config: &ConfigFile, groups: &[&str], kind: IdentityKind) -> bool {
    std::ptr::eq(
        advertised(Some(&caller(groups, kind)), config),
        &*TOOLS_LIST,
    )
}

fn caller(groups: &[&str], kind: IdentityKind) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".to_string(),
        user_email: "u@example.com".to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        issued_at: Utc::now(),
        kind,
    }
}

/// The cluster tools in `kind`'s list for a caller holding all three actions.
fn cluster_tools(kind: IdentityKind, block: &str) -> Vec<&'static str> {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let yaml = format!(
        "servers:\n  - name: k\n    kind: kubernetes\n    host: k8s.internal\n    \
         kubernetes: {{ ca_file: {ca}, token_file: /run/token{block} }}\n\
         permissions:\n  - group: agents\n    grants:\n      \
         - {{ server: k, action: cluster_read, scope: cluster_wide }}\n      \
         - {{ server: k, action: cluster_act, scope: {{ namespaces: [web] }} }}\n      \
         - {{ server: k, action: mint, scope: {{ namespaces: [web] }} }}\n"
    );
    let config = ConfigFile::from_yaml_str(&yaml).expect("yaml parses");
    let identity = caller(&["agents"], kind);
    let list = advertised_extra(Some(&identity), &config).tools;
    list[TOOLS_LIST.tools.len()..]
        .iter()
        .map(|t| t.name)
        .collect()
}

/// A person cannot claim the run that an act and a mint need, and a tool
/// without its backend or its list in the config answers nobody.
#[test]
fn cluster_tools_are_those_the_caller_can_really_use() {
    let reads = [
        "k8s_get",
        "k8s_logs",
        "k8s_events",
        "k8s_top",
        "rollout_status",
    ];
    assert_eq!(cluster_tools(IdentityKind::Sso, ""), reads);
    let mut bare = reads.to_vec();
    // A restart needs only a cluster_act grant, no operator allowlist.
    bare.extend(["k8s_restart", "mint_secret"]);
    assert_eq!(cluster_tools(IdentityKind::Service, ""), bare);
    // Listed, but for a namespace the grants do not reach.
    let elsewhere = ", job_run: [{ namespace: other, cronjob: report }], \
                     mint_service_accounts: [{ namespace: other, name: reader }]";
    assert_eq!(cluster_tools(IdentityKind::Service, elsewhere), bare);
    let full = ", loki_url: \"http://loki\", prometheus_url: \"http://prom\", \
                job_run: [{ namespace: web, cronjob: report }], \
                mint_service_accounts: [{ namespace: web, name: reader }]";
    assert_eq!(cluster_tools(IdentityKind::Service, full).len(), 11);
}

fn mutating_for(groups: &[&str], kind: IdentityKind) -> bool {
    mutating_under(&config(), groups, kind)
}

#[test]
fn a_service_account_without_a_write_grant_is_read_only() {
    assert!(!mutating_for(&["readers"], IdentityKind::Service));
    assert!(!mutating_for(&[], IdentityKind::Service), "no grant at all");
}

#[test]
fn one_writable_database_is_enough_for_the_mutating_list() {
    for groups in [
        &["sandbox-writers"][..],
        &["readers", "sandbox-writers"],
        &["lab-writers"],
    ] {
        assert!(mutating_for(groups, IdentityKind::Service), "{groups:?}");
    }
}

/// The `writes` rule of `list_databases` and `whoami`: a `query_write` grant
/// counts where a write can land. Boot validation refuses these grants, so
/// they are added past it; the rule must not depend on it.
#[test]
fn a_write_grant_counts_only_where_a_write_can_land() {
    for (server, database, lands, why) in [
        ("prod", "app", false, "no write_role"),
        ("prod", "gone", false, "no such database"),
        ("gone", "*", false, "no such server"),
        ("docs", "*", false, "engine without writes"),
        ("prod", "*", true, "the wildcard also covers `sandbox`"),
    ] {
        let mut config = config();
        let readers = config
            .permissions
            .first_mut()
            .expect("readers is the first block");
        readers.grants.push(Grant::new(
            server,
            database,
            Action::QueryWrite,
            Constraints::default(),
        ));
        assert_eq!(
            mutating_under(&config, &["readers"], IdentityKind::Service),
            lands,
            "{server}/{database}: {why}"
        );
    }
}

/// DB grants may widen an SSO caller, and the list does not read them.
#[test]
fn an_sso_caller_who_may_hold_store_grants_is_answered_the_mutating_list() {
    for groups in [&["readers"][..], &["sandbox-writers"], &[]] {
        assert!(mutating_for(groups, IdentityKind::Sso), "{groups:?}");
    }
}

/// With `permissions_store: {driver: none}` the YAML grants are all there
/// are, so a person is judged by them like a service account.
#[test]
fn an_sso_caller_without_a_store_is_judged_by_the_yaml_grants() {
    let yaml = format!("{YAML}permissions_store: {{ driver: none }}\n");
    let config = ConfigFile::from_yaml_str(&yaml).expect("yaml parses");
    let mutating = |groups: &[&str]| mutating_under(&config, groups, IdentityKind::Sso);
    assert!(!mutating(&["readers"]));
    assert!(!mutating(&[]));
    assert!(mutating(&["sandbox-writers"]));
}

/// No grant, wherever it is stored, writes to a database without a
/// `write_role`.
#[test]
fn nobody_is_answered_the_mutating_list_when_no_database_accepts_writes() {
    let mut config = config();
    for database in config.servers.iter_mut().flat_map(|s| &mut s.databases) {
        database.write_role = None;
    }
    for kind in [IdentityKind::Sso, IdentityKind::Service] {
        for groups in [&["readers"][..], &["sandbox-writers"]] {
            assert!(!mutating_under(&config, groups, kind), "{groups:?}");
        }
    }
}

/// Not even then without a caller: nothing says whose list it is.
#[test]
fn no_identity_is_the_mutating_list() {
    let nothing_configured = ConfigFile::from_yaml_str("servers: []\n").expect("yaml parses");
    for config in [config(), nothing_configured] {
        assert!(std::ptr::eq(advertised(None, &config), &*TOOLS_LIST));
    }
}
