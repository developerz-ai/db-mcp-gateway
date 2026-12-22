//! `load_yaml_str`: the fail-fast parse + secret-resolution boot path.

use crate::config::secret::SecretError;
use crate::config::yaml::{ConfigFile, ConfigFileError, ConfigLoadError};

/// `load_yaml_str` is the canonical boot path: parse failure AND
/// unresolved-secret failure both bubble out the same `?`, so `main`
/// (and future `SIGHUP`) can't accidentally start with half-loaded state.
#[test]
fn load_yaml_str_aborts_on_unresolved_secret() {
    let yaml = r#"
servers:
  - name: s
    kind: postgres
    host: h
    databases:
      - { name: d, role: ro, password: vault:secret/x }
"#;
    // Vault backend isn't implemented → resolve fails → load fails.
    let err = ConfigFile::load_yaml_str(yaml).expect_err("vault ref must abort load");
    let ConfigLoadError::Secrets(errors) = &err else {
        panic!("expected ConfigLoadError::Secrets, got {err:?}");
    };
    assert!(
        matches!(errors[0].error, SecretError::BackendNotImplemented(_)),
        "{err}"
    );
}

/// `load` is what a reload runs. It used to stop at the first reference and
/// say neither whose it was nor why, so a secret mount that was not there yet
/// cost one signal per file.
#[test]
fn load_names_every_unresolved_reference_its_owner_and_the_cause() {
    let yaml = r#"
servers:
  - name: s
    kind: postgres
    host: h
    databases:
      - { name: d, role: ro, password: "${FILE:/nonexistent/db-ro}" }
permissions:
  - { group: svc, grants: [] }
service_accounts:
  - { name: bot, group: svc, token: "${FILE:/nonexistent/svc-token}" }
"#;
    let err = ConfigFile::load_yaml_str(yaml).expect_err("nothing is mounted");
    let text = err.to_string();
    for needle in [
        "2 secret reference(s)",
        "servers[s].databases[d].password",
        "/nonexistent/db-ro",
        "service_accounts[bot].tokens[0]",
        "/nonexistent/svc-token",
        "No such file",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
}

/// Parse errors from `load_yaml_str` come through the same composite
/// error — callers see one type at the boundary, not two.
#[test]
fn load_yaml_str_surfaces_parse_errors() {
    let yaml = r#"
servers:
  - { name: dup, kind: postgres, host: a }
  - { name: dup, kind: postgres, host: b }
"#;
    let err = ConfigFile::load_yaml_str(yaml).expect_err("duplicate names rejected");
    assert!(
        matches!(err, ConfigLoadError::File(ConfigFileError::Invalid(_))),
        "expected ConfigLoadError::File(Invalid), got {err:?}"
    );
}

/// Literals resolve trivially, so `load_yaml_str` returns the same
/// `ConfigFile` shape as `from_yaml_str` for the happy path.
#[test]
fn load_yaml_str_succeeds_with_literal_passwords() {
    let yaml = r#"
servers:
  - name: s
    kind: postgres
    host: h
    databases:
      - { name: d, role: ro, password: hunter2 }
"#;
    let cfg = ConfigFile::load_yaml_str(yaml).expect("literal passwords resolve");
    assert_eq!(cfg.servers.len(), 1);
}
