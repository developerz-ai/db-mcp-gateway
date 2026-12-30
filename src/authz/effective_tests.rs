use super::*;
use crate::auth::SessionId;
use crate::config::schema::{ReasonPattern, ReasonPatterns};
use crate::config::{Database, Password, ServerKind, Tls};

fn identity(groups: &[&str]) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "test-sub".to_string(),
        user_email: "test@example.com".to_string(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        issued_at: chrono::Utc::now(),
        kind: crate::auth::IdentityKind::Sso,
    }
}

fn database(name: &str) -> Database {
    Database {
        name: name.to_string(),
        role: "ro".to_string(),
        password: Password::Literal("pw".into()),
        description: String::new(),
        auth_database: None,
        connect_name: None,
        pool: None,
        write_role: None,
        write_password: None,
    }
}

fn server(name: &str) -> Server {
    Server {
        name: name.to_string(),
        kind: ServerKind::Postgres,
        description: String::new(),
        host: "h".to_string(),
        port: 5432,
        tls: Tls::Required,
        tls_ca_file: None,
        kubernetes: None,
        pool: None,
        databases: vec![database("app")],
    }
}

fn grant(server: &str, database: &str, action: Action) -> Grant {
    Grant {
        except: Vec::new(),
        profile: None,
        expires_at: None,
        scope: None,
        server: server.to_string(),
        database: database.to_string(),
        action,
        constraints: Constraints::default(),
    }
}

fn grant_with(server: &str, database: &str, action: Action, constraints: Constraints) -> Grant {
    Grant {
        except: Vec::new(),
        profile: None,
        expires_at: None,
        scope: None,
        server: server.to_string(),
        database: database.to_string(),
        action,
        constraints,
    }
}

fn permission(group: &str, server: &str, action: Action) -> Permission {
    Permission {
        subject: crate::config::schema::Subject::Group(group.to_string()),
        grants: vec![grant(server, "*", action)],
    }
}

// --- can_see_server_effective ---

#[test]
fn db_grant_alone_makes_server_visible() {
    let id = identity(&["nobody"]);
    let server = server("prod");
    let db_grants = vec![grant("prod", "app", Action::QueryRead)];
    assert!(can_see_server_effective(&id, &server, &[], &db_grants));
}

#[test]
fn db_grant_respects_database_existence() {
    let id = identity(&["nobody"]);
    let server = server("prod"); // databases = [app]
    let db_grants = vec![grant("prod", "missing", Action::QueryRead)];
    assert!(!can_see_server_effective(&id, &server, &[], &db_grants));
}

#[test]
fn yaml_and_db_grants_merge_visibly() {
    let id = identity(&["engineers"]);
    let server = server("prod");
    let yaml_perms = vec![permission("engineers", "staging", Action::QueryRead)];
    let db_grants = vec![grant("prod", "app", Action::QueryRead)];
    // Visible because DB grant covers prod, even though YAML doesn't.
    assert!(can_see_server_effective(
        &id,
        &server,
        &yaml_perms,
        &db_grants
    ));
}

fn patterns(sources: &[&str]) -> ReasonPatterns {
    sources
        .iter()
        .map(|source| ReasonPattern::parse(source).unwrap())
        .collect()
}

// --- evaluate_effective ---

#[test]
fn db_grant_alone_grants_access() {
    let id = identity(&["nobody"]);
    let db_grants = vec![grant("prod", "app", Action::QueryRead)];
    let decision = evaluate_effective(&id, Action::QueryRead, "prod", "app", &[], &db_grants);
    assert_eq!(
        decision,
        Decision::Allow {
            constraints: Constraints::default()
        }
    );
}

#[test]
fn db_grant_respects_action_hierarchy() {
    let id = identity(&["nobody"]);
    let db_grants = vec![grant("prod", "app", Action::SchemaRead)];
    // SchemaRead grant doesn't cover QueryRead.
    let decision = evaluate_effective(&id, Action::QueryRead, "prod", "app", &[], &db_grants);
    assert_eq!(decision, Decision::Deny);
}

#[test]
fn yaml_and_db_grants_merge_constraints() {
    let id = identity(&["oncall"]);
    let yaml_perms = vec![Permission {
        subject: crate::config::schema::Subject::Group("oncall".to_string()),
        grants: vec![grant_with(
            "prod",
            "app",
            Action::QueryRead,
            Constraints {
                require_reason: false,
                row_limit: Some(10_000),
                statement_timeout_ms: None,
                reason_patterns: patterns(&["TICKET-"]),
            },
        )],
    }];
    let db_grants = vec![grant_with(
        "prod",
        "app",
        Action::QueryRead,
        Constraints {
            require_reason: true,
            row_limit: Some(1_000),
            statement_timeout_ms: Some(5_000),
            reason_patterns: patterns(&["approved$"]),
        },
    )];
    let decision = evaluate_effective(
        &id,
        Action::QueryRead,
        "prod",
        "app",
        &yaml_perms,
        &db_grants,
    );
    assert_eq!(
        decision,
        Decision::Allow {
            constraints: Constraints {
                require_reason: true,
                row_limit: Some(1_000),
                statement_timeout_ms: Some(5_000),
                reason_patterns: patterns(&["approved$", "TICKET-"]),
            }
        }
    );
}

#[test]
fn evaluate_merges_yaml_and_db_most_restrictive() {
    let id = identity(&["engineers"]);
    let yaml_perms = vec![Permission {
        subject: crate::config::schema::Subject::Group("engineers".to_string()),
        grants: vec![grant_with(
            "*",
            "*",
            Action::QueryRead,
            Constraints {
                require_reason: false,
                row_limit: Some(50_000),
                statement_timeout_ms: Some(30_000),
                reason_patterns: patterns(&["TICKET-"]),
            },
        )],
    }];
    let excluded = |db, action| {
        grant_with(
            "prod",
            db,
            action,
            Constraints {
                reason_patterns: patterns(&["excluded"]),
                ..Constraints::default()
            },
        )
    };
    let mut expired = excluded("app", Action::QueryRead);
    expired.expires_at = Some(chrono::DateTime::UNIX_EPOCH);
    let db_grants = vec![
        grant_with(
            "prod",
            "app",
            Action::QueryRead,
            Constraints {
                require_reason: false,
                row_limit: Some(100),
                statement_timeout_ms: Some(1_000),
                reason_patterns: patterns(&["approved$"]),
            },
        ),
        grant("prod", "app", Action::QueryRead),
        excluded("app", Action::SchemaRead),
        excluded("other", Action::QueryRead),
        expired,
    ];
    let decision = evaluate_effective(
        &id,
        Action::QueryRead,
        "prod",
        "app",
        &yaml_perms,
        &db_grants,
    );
    assert_eq!(
        decision,
        Decision::Allow {
            constraints: Constraints {
                require_reason: false,
                row_limit: Some(100),              // most restrictive
                statement_timeout_ms: Some(1_000), // most restrictive
                reason_patterns: patterns(&["TICKET-", "approved$"]),
            }
        }
    );
}
