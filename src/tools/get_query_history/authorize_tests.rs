use super::*;
use crate::auth::SessionId;

const YAML: &str = r#"
servers:
  - name: prod
    kind: postgres
    description: prod
    host: prod.db.internal
    databases:
      - { name: app, role: ro, password: pw }

permissions:
  - group: auditors
    grants:
      - server: prod
        database: app
        action: history_read
        constraints:
          require_reason: true
  - group: readers
    grants:
      - { server: prod, database: app, action: history_read }
"#;

fn identity(group: &str) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".to_string(),
        user_email: "u@example.com".to_string(),
        groups: vec![group.to_string()],
        issued_at: chrono::Utc::now(),
        kind: crate::auth::IdentityKind::Sso,
    }
}

fn args(reason: Option<&str>) -> Arguments {
    Arguments {
        server: "prod".into(),
        database: "app".into(),
        since: None,
        limit: None,
        cursor: None,
        sql_sha256: None,
        reason: reason.map(str::to_string),
    }
}

fn rejected_code(group: &str, reason: Option<&str>) -> Option<OutcomeCode> {
    let config = ConfigFile::from_yaml_str(YAML).expect("yaml parses");
    authorize(&identity(group), &config, &[], &args(reason))
        .err()
        .map(|outcome| outcome.code)
}

/// Same code as `run_query`'s missing-reason path; an empty string is
/// not a reason.
#[test]
fn require_reason_applies_to_history() {
    assert_eq!(
        rejected_code("auditors", None),
        Some(OutcomeCode::ReasonRequired)
    );
    assert_eq!(
        rejected_code("auditors", Some("")),
        Some(OutcomeCode::ReasonRequired)
    );
    assert_eq!(rejected_code("auditors", Some("INC-7 review")), None);
}

#[test]
fn no_reason_needed_without_the_constraint() {
    assert_eq!(rejected_code("readers", None), None);
}

#[test]
fn no_grant_is_forbidden_before_any_reason_check() {
    assert_eq!(rejected_code("nobody", None), Some(OutcomeCode::Forbidden));
}
