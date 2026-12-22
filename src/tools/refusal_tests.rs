use chrono::Utc;

use super::*;
use crate::auth::{IdentityKind, SessionId};
use crate::config::{Action, Constraints};
use crate::tools::{DESCRIBE_SCHEMA, LIST_DATABASES, RUN_QUERY};

fn config() -> ConfigFile {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let yaml = format!(
        r#"
servers:
  - name: prod
    kind: postgres
    host: prod.internal
    databases:
      - {{ name: app, role: ro, password: x }}
      - {{ name: billing, role: ro, password: x }}
  - name: secret
    kind: postgres
    host: secret.internal
    databases: [{{ name: app, role: ro, password: x }}]
  - name: cluster
    kind: kubernetes
    host: k8s.internal
    kubernetes: {{ ca_file: {ca}, token_file: /run/token }}
  - name: hidden-cluster
    kind: kubernetes
    host: k8s.internal
    kubernetes: {{ ca_file: {ca}, token_file: /run/token }}
permissions:
  - group: readers
    grants:
      - {{ server: prod, database: app, action: schema_read }}
  - group: operators
    grants:
      - {{ server: cluster, action: cluster_read, scope: {{ namespaces: [web, api] }} }}
"#
    );
    ConfigFile::from_yaml_str(&yaml).expect("yaml parses")
}

fn caller(groups: &[&str]) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".to_string(),
        user_email: "u@example.com".to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        issued_at: Utc::now(),
        kind: IdentityKind::Sso,
    }
}

/// `(code, message, hint)` of a refused `run_query`.
fn refused(groups: &[&str], server: &str, database: &str) -> (OutcomeCode, String, String) {
    refused_with(&[], groups, (RUN_QUERY, server, Some(database)))
}

fn refused_with(
    db_grants: &[Grant],
    groups: &[&str],
    (tool, server, database): (&'static str, &str, Option<&str>),
) -> (OutcomeCode, String, String) {
    let asked = Asked {
        tool,
        server,
        database,
    };
    let outcome = refuse(&caller(groups), &config(), db_grants, asked);
    let Reply::Directed(hint) = outcome.reply else {
        panic!("a refusal gives directions: {:?}", outcome.reply);
    };
    let message = outcome.error_message.expect("message");
    (outcome.code, message, hint)
}

/// The one thing this module must never do: tell a caller that a name it
/// holds nothing on is real, a cluster's and its kind included.
#[test]
fn an_ungranted_server_reads_exactly_like_one_that_does_not_exist() {
    for groups in [&[][..], &["readers"], &["operators"]] {
        for tool in [RUN_QUERY, DESCRIBE_SCHEMA, LIST_DATABASES] {
            let database = (tool != LIST_DATABASES).then_some("app");
            let unknown = refused_with(&[], groups, (tool, "nosuch", database));
            assert_eq!(unknown.0, OutcomeCode::Forbidden);
            for real in ["secret", "hidden-cluster"] {
                let ungranted = refused_with(&[], groups, (tool, real, database));
                assert_eq!(ungranted, unknown, "{groups:?} {tool} {real}");
            }
        }
    }
}

#[test]
fn an_ungranted_database_reads_exactly_like_one_that_does_not_exist() {
    let ungranted = refused(&["readers"], "prod", "billing");
    assert_eq!(ungranted, refused(&["readers"], "prod", "nosuch"));
    assert!(!ungranted.2.contains("billing"), "{}", ungranted.2);
}

#[test]
fn a_guessed_name_is_answered_with_the_names_the_caller_has() {
    let (_, message, hint) = refused(&["readers", "operators"], "primary", "app");
    assert_eq!(message, "no grants for this server/database");
    assert!(hint.contains("prod (postgres: app)"), "{hint}");
    assert!(hint.contains("cluster (kubernetes)"), "{hint}");
    assert!(hint.contains("list_servers"), "{hint}");
    for unseen in ["secret", "hidden-cluster", "billing"] {
        assert!(!hint.contains(unseen), "{unseen}: {hint}");
    }
    let (_, _, hint) = refused(&[], "primary", "app");
    assert!(hint.contains("whoami"), "{hint}");
}

#[test]
fn a_database_tool_on_a_granted_cluster_is_told_the_kind_and_the_tools() {
    let (code, message, hint) = refused(&["readers", "operators"], "cluster", "web");
    assert_eq!(code, OutcomeCode::UnsupportedBackend);
    assert!(message.contains("kubernetes"), "{message}");
    assert!(message.contains(RUN_QUERY), "{message}");
    assert!(hint.contains("k8s_get"), "{hint}");
    assert!(hint.contains("(namespace web or api)"), "{hint}");
    // No Loki or Prometheus is configured, so neither tool is suggested.
    assert!(!hint.contains("logs_query"), "{hint}");
    // Where the data the caller was after can be.
    assert!(hint.contains("prod (postgres: app)"), "{hint}");
}

#[test]
fn a_grant_too_narrow_for_the_tool_is_named() {
    let (code, message, hint) = refused(&["readers"], "prod", "app");
    assert_eq!(code, OutcomeCode::Forbidden);
    assert!(message.contains("do not cover run_query"), "{message}");
    assert!(hint.contains("schema_read"), "{hint}");
    assert!(hint.contains(DESCRIBE_SCHEMA), "{hint}");
}

#[test]
fn a_grant_from_the_store_shows_like_one_from_the_yaml() {
    let grant = Grant::new("secret", "app", Action::SchemaRead, Constraints::default());
    let (_, _, hint) = refused_with(&[grant], &[], (RUN_QUERY, "primary", Some("app")));
    assert!(hint.contains("secret (postgres: app)"), "{hint}");
}

#[test]
fn a_long_list_is_cut_and_counted() {
    let names: Vec<String> = (0..MAX_NAMES + 3).map(|n| format!("db{n}")).collect();
    let text = some_of(names.iter(), ", ");
    assert!(text.ends_with("db11 and 3 more"), "{text}");
    assert_eq!(some_of(names[..2].iter(), " or "), "db0 or db1");
}
