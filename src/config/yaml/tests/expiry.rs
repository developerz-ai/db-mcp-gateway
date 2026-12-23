//! `expires_at` on a YAML grant: the actions that exist nowhere else can be
//! time-boxed, and the box closes by itself.

use chrono::{DateTime, Duration, Utc};

use crate::auth::{Identity, IdentityKind, SessionId};
use crate::authz::{Decision, can_see_server_at, evaluate_effective_at, live_grants};
use crate::config::Action;
use crate::config::yaml::{ConfigFile, ConfigFileError};

fn yaml(expires_at: &str) -> String {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    format!(
        "servers:
  - name: k
    kind: kubernetes
    host: k8s.internal
    kubernetes: {{ ca_file: {ca}, token_file: /run/token }}
permissions:
  - group: agents
    grants:
      - server: k
        action: cluster_act
        scope: {{ namespaces: [web] }}
        expires_at: {expires_at}
"
    )
}

fn agent() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "service:agent".into(),
        user_email: "agent@example.com".into(),
        groups: vec!["agents".into()],
        issued_at: Utc::now(),
        kind: IdentityKind::Service,
    }
}

/// One config, never reloaded: the call, the server list and what a tool list
/// or a refusal reads all change at the instant itself.
#[test]
fn a_grant_ends_at_its_instant_for_every_reader() {
    let config = ConfigFile::from_yaml_str(&yaml("2030-01-31T20:00:00+02:00")).expect("parses");
    let ends: DateTime<Utc> = "2030-01-31T18:00:00Z".parse().expect("time");
    let grants = &config.permissions;
    let state = |now| {
        let act = Action::ClusterAct;
        let decision = evaluate_effective_at(&agent(), act, ("k", "web"), grants, &[], now);
        (
            decision != Decision::Deny,
            can_see_server_at(&agent(), &config.servers[0], grants, &[], now),
            live_grants(&agent(), grants, &[], now).count(),
            config.expired_grants(now).len(),
        )
    };
    assert_eq!(state(ends - Duration::microseconds(1)), (true, true, 1, 0));
    assert_eq!(state(ends), (false, false, 0, 1));
}

/// Grants of one subject and action that end together: the warning tells them
/// apart, by where they stand and by what they are on.
#[test]
fn each_expired_grant_is_named_by_its_place_and_target() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let yaml = format!(
        "servers:
  - {{ name: pg, kind: postgres, host: h, role: ro, password: x, databases: [app, billing] }}
  - {{ name: k, kind: kubernetes, host: h, kubernetes: {{ ca_file: {ca}, token_file: /t }} }}
permissions:
  - group: ops
  - group: agents
    grants:
      - {{ server: pg, database: app, action: query_read, expires_at: 2020-01-31T18:00:00Z }}
      - {{ server: pg, database: '*', action: query_read }}
      - {{ server: pg, database: billing, action: query_read, expires_at: 2020-01-31T18:00:00Z }}
      - {{ server: k, action: mint, scope: {{ namespaces: [web, api] }}, expires_at: 2020-01-31T18:00:00Z }}
      - {{ server: k, action: mint, scope: cluster_wide, expires_at: 2020-01-31T18:00:00Z }}
"
    );
    let config = ConfigFile::from_yaml_str(&yaml).expect("old grants load");
    let warnings = config.expired_grants(Utc::now());
    let expected = [
        ("permissions[1].grants[0]: ", "grant on `pg`/`app` expired"),
        (
            "permissions[1].grants[2]: ",
            "grant on `pg`/`billing` expired",
        ),
        (
            "permissions[1].grants[3]: ",
            "`k` (namespaces `web`, `api`)",
        ),
        ("permissions[1].grants[4]: ", "`k` (cluster wide)"),
    ];
    assert_eq!(warnings.len(), expected.len(), "{warnings:#?}");
    for (warning, (entry, target)) in warnings.iter().zip(expected) {
        assert!(warning.starts_with(entry), "{entry}: {warning}");
        assert!(warning.contains(target), "{target}: {warning}");
    }
}

/// Whoever removes a server need not look for old grants on it. How a grant is
/// written is still checked: its end can be moved.
#[test]
fn an_expired_grant_needs_no_target_and_keeps_its_shape() {
    let load = |grant: &str, ends: &str| {
        ConfigFile::from_yaml_str(&format!(
            "servers:
  - {{ name: pg, kind: postgres, host: h, role: ro, password: x, databases: [app] }}
permissions:
  - group: ops
    grants:
      - {{ {grant}{ends} }}
"
        ))
    };
    let expired = ", expires_at: 2020-01-31T18:00:00Z";
    for grant in [
        "server: gone, database: app, action: query_read",
        "server: pg, database: gone, action: query_read",
        "server: pg, database: '*', except: [gone], action: query_read",
        "server: pg, database: app, action: query_write",
        "server: gone, action: cluster_act, scope: cluster_wide",
        "server: pg, action: mint, scope: cluster_wide",
    ] {
        load(grant, "").expect_err(grant);
        load(grant, expired).unwrap_or_else(|err| panic!("{err}\n{grant}"));
    }
    for grant in [
        "server: gone, database: '', action: query_read",
        "server: gone, database: app, except: [app], action: query_read",
        "server: gone, database: app, action: query_read, constraints: { row_limit: 0 }",
        "server: gone, database: app, action: query_read, scope: cluster_wide",
        "server: gone, action: mint",
        "server: '*', action: cluster_read, scope: cluster_wide",
        "server: '*', action: cluster_act, scope: cluster_wide",
        "server: '*', action: mint, scope: cluster_wide",
        "server: ' ', action: mint, scope: cluster_wide",
    ] {
        load(grant, expired).expect_err(grant);
    }
}

/// Time the file by the clock, not by who last deployed it: a config whose
/// grant has run out still boots, and says so.
#[test]
fn a_past_expiry_is_a_warning_and_a_bad_one_an_error_at_its_line() {
    let file = tempfile::NamedTempFile::new().expect("temp config");
    std::fs::write(file.path(), yaml("2020-01-31T18:00:00Z")).expect("write");
    let config = ConfigFile::from_file(file.path()).expect("an old grant never stops a boot");
    let warnings = config.expired_grants(Utc::now());
    assert_eq!(warnings.len(), 1);
    for needle in [
        "group `agents`",
        "`cluster_act`",
        "`k`",
        "2020-01-31T18:00:00Z",
    ] {
        assert!(warnings[0].contains(needle), "{needle}: {}", warnings[0]);
    }

    for bad in ["2030-01-31T18:00:00", "soon", ""] {
        std::fs::write(file.path(), yaml(bad)).expect("write");
        let err = ConfigFile::from_file(file.path()).expect_err(bad);
        assert!(matches!(err, ConfigFileError::Parse { .. }), "{err:?}");
        let at = format!("{}:12:", file.path().display());
        let text = err.to_string();
        assert!(text.starts_with(&at), "{bad:?}: {text}");
        assert!(text.contains("RFC 3339 time with an offset"), "{text}");
    }
}
