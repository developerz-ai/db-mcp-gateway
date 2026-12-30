//! A config read from a file: every failure of one pass, each at its line.

use std::io::Write as _;

use crate::config::yaml::{ConfigFile, ConfigFileError};

#[test]
fn invalid_reason_patterns_locate_their_value_without_printing_it() {
    let file = tempfile::NamedTempFile::new().expect("temp config");
    let bad = "(example-sensitive-text";
    let long = "x".repeat(257);
    for (before, line, invalid) in [
        (
            "permissions:\n  - group: g\n    grants:\n      - server: s\n        database: app\n        action: query_read\n        constraints:\n          reason_pattern:",
            8,
            bad,
        ),
        (
            "constraint_profiles:\n  unused:\n    reason_pattern:",
            3,
            bad,
        ),
        (
            "constraint_profiles:\n  unused:\n    reason_pattern:",
            3,
            long.as_str(),
        ),
        (
            "constraint_profiles:\n  unused:\n    reason_pattern:",
            3,
            "",
        ),
    ] {
        let yaml = format!("{before} '{invalid}'\n");
        std::fs::write(file.path(), yaml).expect("write config");
        let error = ConfigFile::from_file(file.path()).expect_err("bad pattern must stop boot");
        let text = error.to_string();
        assert!(
            text.starts_with(&format!("{}:{line}:", file.path().display())),
            "{text}"
        );
        assert!(text.contains("reason_pattern"), "{text}");
        assert!(!format!("{error:?}").contains(bad));
        assert!(!text.contains(&long));
    }
}

/// The rendered failures, their file's path cut off, in the order reported.
fn failures(yaml: &str) -> Vec<String> {
    let mut file = tempfile::NamedTempFile::new().expect("temp config");
    file.write_all(yaml.as_bytes()).expect("write");
    let path = file.path().display().to_string();
    let error = ConfigFile::from_file(file.path()).expect_err("config must be rejected");
    let each = error.into_list().into_iter();
    each.map(|failure| {
        assert!(
            matches!(failure, ConfigFileError::At { .. }),
            "no position: {failure}"
        );
        let text = failure.to_string();
        let rest = text.strip_prefix(&path).map(str::to_string);
        rest.unwrap_or_else(|| panic!("names no file: {text}"))
    })
    .collect()
}

fn assert_failures(yaml: &str, expected: &[(&str, &str)]) {
    let found = failures(yaml);
    let matches = found.len() == expected.len()
        && found
            .iter()
            .zip(expected)
            .all(|(text, (at, what))| text.starts_with(at) && text.contains(what));
    assert!(matches, "expected {expected:#?}\nfound {found:#?}");
}

/// One mistake per item, one abort. The second grant and the second account
/// used to wait for the boots after the first was fixed.
#[test]
fn every_failure_is_reported_once_at_its_own_line() {
    let yaml = r#"gateway: { env: production }
permissions_store: { driver: none }
servers:
  - name: prod
    kind: postgres
    host: db
    databases:
      - { name: app, role: ro, password: "${ENV:PW}" }
      - { name: app, role: ro, password: "${ENV:PW}" }
      - name: billing
        role: ro
        password: hunter2
  - { name: prod, kind: postgres, host: db }
  - { name: other, kind: postgres, host: db, port: 0 }
permissions:
  - group: a
    grants:
      - { server: nope, database: app, action: query_read }
      - { server: prod, database: app, action: query_read }
      - { server: prod, database: nope, action: query_read }
      - { server: prod, database: app, action: query_write }
      - { server: prod, database: app, action: query_read, constraints: { row_limit: 0 } }
      - { server: prod, database: app, except: [app], action: query_read }
      - { server: "*", action: cluster_read, scope: cluster_wide }
  - group: a
  - user: " "
admin: { enabled: true, group: admins }
service_accounts:
  - { name: bot, group: nope, token: "${ENV:T}" }
  - { name: Bad, group: a, token: "${ENV:T}" }
logging:
  stream:
    - kind: stdout
    - { kind: syslog, host: "", port: 514 }
"#;
    assert_failures(
        yaml,
        &[
            (":2:", "driver = none"),
            (":9:9:", "duplicate database `app`"),
            (":13:5:", "duplicate server name `prod`"),
            (":14:5:", "port: 0"),
            (":18:9: permissions[0].grants[0]: ", "unknown server `nope`"),
            (":20:9:", "unknown database `nope`"),
            (":21:9:", "no `write_role`"),
            (":22:9:", "row_limit: 0"),
            (":23:9:", "sets `except:`"),
            (":24:9:", "must name one server"),
            (":25:5: permissions[1]: ", "duplicate permission group `a`"),
            (":26:5:", "must be non-empty"),
            (
                ":29:5: service_accounts[0]: ",
                "has no `permissions:` block",
            ),
            (":30:5: service_accounts[1]: ", "account name must match"),
            (":34:7:", "`host` must be non-blank"),
            (":10:9:", "databases[billing].password"),
        ],
    );
}

/// A `permissions` entry that cannot be read hides none of the unknown profiles
/// around it, and the ones after it keep their own index.
#[test]
fn an_entry_that_does_not_convert_hides_no_unknown_profile() {
    let yaml = r#"permissions:
  - group: a
    grants:
      - { server: s, database: d, action: query_read, profile: nope }
  - { group: b, user: b }
  - group: c
    grants:
      - { server: s, database: d, action: query_read }
      - { server: s, database: d, action: query_read, profile: neither }
"#;
    assert_failures(
        yaml,
        &[
            (":4:9: permissions[0].grants[0]: ", "`nope`"),
            (":5:5:", "exactly one of `group:` or `user:`"),
            (":9:9: permissions[2].grants[1]: ", "`neither`"),
        ],
    );
}

/// The conversions that run before validation report the same way: a secret
/// mount missing under two clusters is one abort.
#[test]
fn every_item_that_does_not_convert_is_reported() {
    let yaml = r#"servers:
  - name: a
    kind: kubernetes
    host: k8s
    kubernetes: { ca_file: /nonexistent/a.crt, token_file: /t }
  - name: b
    kind: kubernetes
    host: k8s
    kubernetes: { ca_file: /nonexistent/b.crt, token_file: /t }
  - { name: c, kind: postgres, host: db, databases: [app] }
permissions:
  - { group: g, user: u }
constraint_profiles: {}
service_accounts:
  - { name: bot, group: g }
admin: { enabled: true }
"#;
    assert_failures(
        yaml,
        &[
            (":2:5:", "/nonexistent/a.crt"),
            (":6:5:", "/nonexistent/b.crt"),
            (":10:5:", "has no `role`"),
            (":12:5:", "exactly one of `group:` or `user:`"),
            (":15:5:", "is required"),
            (":16:", "admin.group"),
        ],
    );
    let profiles = "permissions:\n  - group: g\n    grants:\n      - { server: s, database: d, \
                    action: query_read, profile: x }\n      - { server: s, database: d, action: \
                    query_read, profile: y }\n";
    assert_failures(profiles, &[(":4:9:", "`x`"), (":5:9:", "`y`")]);
}

/// Clusters that share a backend are refused together, at the first of them.
#[test]
fn a_shared_backend_points_at_its_first_server() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let cluster = |name: &str| {
        format!(
            "  - name: {name}\n    kind: kubernetes\n    host: k8s\n    kubernetes: {{ ca_file: \
             {ca}, token_file: /t, loki_url: \"http://loki\" }}\n"
        )
    };
    let yaml = format!(
        "servers:\n  - {{ name: pg, kind: postgres, host: h }}\n{}{}",
        cluster("a"),
        cluster("b")
    );
    assert_failures(&yaml, &[(":3:5:", "`a`, `b` share one `loki_url`")]);
}

/// A tenant the backend would refuse, or that would read several clusters, is
/// told at its server.
#[test]
fn a_bad_tenant_points_at_its_server() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let cluster = |name: &str, more: &str| {
        format!(
            "  - name: {name}\n    kind: kubernetes\n    host: k8s\n    kubernetes: {{ ca_file: \
             {ca}, token_file: /t, {more} }}\n"
        )
    };
    let yaml = format!(
        "servers:\n{}{}{}",
        cluster("a", "loki_url: \"http://a\", loki_tenant: \"x|y\""),
        cluster("b", "prometheus_url: \"http://b\", prometheus_tenant: x/y"),
        cluster("c", "loki_tenant: x"),
    );
    assert_failures(
        &yaml,
        &[
            (":2:5:", "`loki_tenant` must name one tenant"),
            (":6:5:", "`prometheus_tenant` must be"),
            (":10:5:", "`loki_tenant` needs a `loki_url`"),
        ],
    );
}

/// A config that is refused lists what 3.0 will refuse too, at its own key, and
/// one mistake is still one line: a production literal is not also a broken
/// reference.
#[test]
fn a_refused_config_lists_the_deprecated_ones_after() {
    let yaml = |env: &str| {
        format!(
            "gateway: {{ env: {env} }}
servers:
  - name: prod
    kind: postgres
    host: db
    port: 0
    role: ro
    password: \"${{ENV:PW}} \"
    databases: [app]
admin:
  enabled: true
  group: admins
  session_max_age_secs: 0
"
        )
    };
    let (port, age) = ((":3:5:", "port: 0"), (":13:3:", "3.0 will not"));
    assert_failures(
        &yaml("development"),
        &[port, age, (":8:5:", "used as a literal password")],
    );
    assert_failures(
        &yaml("production"),
        &[port, (":9:17:", "inline literal"), age],
    );
}
