//! `kind: kubernetes` and the grants only a name can give.

use crate::config::yaml::{ConfigFile, ConfigFileError};
use crate::config::{Action, GrantScope, ServerKind};

/// One cluster `k` (its `kubernetes:` block plus `extra`), one
/// database `pg/app`, and `grant`.
fn yaml(extra: &str, grant: &str) -> String {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    format!(
        r#"
servers:
  - name: k
    kind: kubernetes
    host: k8s.internal
    kubernetes: {{ ca_file: {ca}, token_file: /run/token{extra} }}
  - name: pg
    kind: postgres
    host: a
    databases:
      - {{ name: app, role: ro, password: x }}
permissions:
  - group: agents
    grants:
      - {{ {grant} }}
"#
    )
}

const READ: &str = "server: k, action: cluster_read, scope: cluster_wide";

fn refused(raw: &str) -> String {
    match ConfigFile::from_yaml_str(raw).expect_err(raw) {
        ConfigFileError::Invalid(message) => message,
        other => other.to_string(),
    }
}

#[test]
fn a_cluster_and_its_grants_load() {
    let config = ConfigFile::from_yaml_str(&yaml("", READ)).unwrap();
    assert_eq!(
        (config.servers[0].kind, config.servers[0].port),
        (ServerKind::Kubernetes, 443)
    );
    let grant = &config.permissions[0].grants[0];
    assert_eq!(
        (grant.action, &grant.scope),
        (Action::ClusterRead, &Some(GrantScope::ClusterWide))
    );
    for grant in [
        "server: k, action: cluster_act, scope: { namespaces: [web, api] }",
        "server: k, action: mint, scope: { namespaces: [web] }",
    ] {
        ConfigFile::from_yaml_str(&yaml("", grant)).unwrap_or_else(|err| panic!("{grant}: {err}"));
    }
}

#[test]
fn a_wildcard_or_unscoped_grant_of_the_three_fails_boot() {
    for action in ["cluster_read", "cluster_act", "mint"] {
        for grant in [
            format!("server: \"*\", action: {action}, scope: cluster_wide"),
            format!("server: \"*\", database: \"*\", action: {action}"),
            format!("server: k, action: {action}"),
            format!("server: k, action: {action}, scope: {{ namespaces: [] }}"),
            format!("server: k, action: {action}, scope: {{ namespaces: [\"*\"] }}"),
            format!("server: k, database: web, action: {action}, scope: cluster_wide"),
            format!("server: nope, action: {action}, scope: cluster_wide"),
            format!("server: pg, database: app, action: {action}, scope: cluster_wide"),
        ] {
            let message = refused(&yaml("", &grant));
            assert!(message.contains(action), "{grant}: {message}");
        }
    }
    for grant in [
        // A database action takes no scope and no cluster.
        "server: pg, database: app, action: query_read, scope: cluster_wide",
        "server: k, database: web, action: query_read",
        "server: \"*\", database: \"*\", action: \"*\"",
    ] {
        refused(&yaml("", grant));
    }
}

#[test]
fn a_cluster_block_is_checked_at_boot() {
    for extra in [
        ", loki_url: \"http://user:hunter2@loki\"",
        ", loki_url: \"file:///etc/passwd\"",
        ", prometheus_url: \"http://prom/?x=1\"",
        ", job_run: [{ namespace: \"*\", cronjob: a }]",
        ", mint_service_accounts: [{ namespace: web, name: \"*\" }]",
        ", insecure_skip_tls_verify: true",
    ] {
        let message = refused(&yaml(extra, READ));
        assert!(!message.contains("hunter2"), "{message}");
    }
    let base = yaml("", READ);
    for (from, to) in [
        ("host: k8s.internal", "host: \"k8s.internal/evil\""),
        ("host: k8s.internal", "host: \"u:p@k8s.internal\""),
        ("/data/test_ca.pem", "/data/no-such-file"),
        // A directory, a file of something else, and a key where a
        // certificate belongs: none could vouch for an API server.
        ("/data/test_ca.pem", "/data"),
        ("/data/test_ca.pem", "/data/check/full.yaml"),
        ("/data/test_ca.pem", "/data/test_idp_pub.pem"),
        ("kind: kubernetes", "kind: postgres"),
    ] {
        refused(&base.replace(from, to));
    }
}

/// A device or a pipe may never end, and a file may have no end in sight.
#[test]
fn the_ca_file_is_a_regular_file_of_bounded_size() {
    let base = yaml("", READ);
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let message = refused(&base.replace(ca, "/dev/null"));
    assert!(message.contains("not a regular file"), "{message}");

    let dir = tempfile::tempdir().unwrap();
    let padded = dir.path().join("ca.pem");
    let mut pem = std::fs::read(ca).unwrap();
    let load = |pem: &[u8]| {
        std::fs::write(&padded, pem).unwrap();
        base.replace(ca, &padded.display().to_string())
    };
    ConfigFile::from_yaml_str(&load(&pem)).unwrap();
    pem.resize(1024 * 1024 + 1, b'\n');
    let message = refused(&load(&pem));
    assert!(message.contains("larger than 1 MiB"), "{message}");
}

/// Minting is for clusters. The refusal says so, whatever the grant's shape.
#[test]
fn a_database_server_refuses_mint_and_says_why() {
    for grant in [
        "server: pg, database: app, action: mint",
        "server: pg, database: app, action: mint, scope: cluster_wide",
        "server: pg, action: mint, scope: { namespaces: [web] }",
    ] {
        let message = refused(&yaml("", grant));
        assert!(
            message.contains("`pg`") && message.contains("kubernetes servers only"),
            "{grant}: {message}"
        );
    }
}

/// Two clusters in one Loki: without a label of its own, a namespace of one
/// is the same namespace of the other.
#[test]
fn a_shared_loki_needs_a_selector_of_each_servers_own() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let two = |a: &str, b: &str| {
        let server = |name: &str, extra: &str| {
            format!(
                "  - name: {name}\n    kind: kubernetes\n    host: k8s.internal\n    \
                 kubernetes: {{ ca_file: {ca}, token_file: /run/token, \
                 loki_url: \"http://loki:3100\"{extra} }}\n"
            )
        };
        format!(
            "servers:\n{}{}permissions:\n  - group: agents\n    grants:\n      \
             - {{ {READ} }}\n",
            server("k", a),
            server("j", b)
        )
    };
    let own = |value: &str| format!(", loki_selector: {{ label: cluster, value: {value} }}");
    for (a, b) in [
        (String::new(), String::new()),
        (own("eu"), String::new()),
        (own("eu"), own("eu")),
    ] {
        let message = refused(&two(&a, &b));
        assert!(message.contains("loki_selector"), "{a} {b}: {message}");
    }
    ConfigFile::from_yaml_str(&two(&own("eu"), &own("us"))).unwrap();
    for bad in [
        ", loki_selector: { label: namespace, value: eu }",
        ", loki_selector: { label: \"a b\", value: eu }",
        ", loki_selector: { label: cluster, value: \"\" }",
    ] {
        refused(&yaml(&format!(", loki_url: \"http://loki\"{bad}"), READ));
    }
    refused(&yaml(&own("eu"), READ));
}

/// Two clusters in one Prometheus: the same rule as for Loki.
#[test]
fn a_shared_prometheus_needs_a_selector_of_each_servers_own() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let two = |a: &str, b: &str| {
        let server = |name: &str, extra: &str| {
            format!(
                "  - name: {name}\n    kind: kubernetes\n    host: k8s.internal\n    \
                 kubernetes: {{ ca_file: {ca}, token_file: /run/token, \
                 prometheus_url: \"http://prom:9090\"{extra} }}\n"
            )
        };
        format!(
            "servers:\n{}{}permissions:\n  - group: agents\n    grants:\n      \
             - {{ {READ} }}\n",
            server("k", a),
            server("j", b)
        )
    };
    let own = |value: &str| format!(", prometheus_selector: {{ label: cluster, value: {value} }}");
    for (a, b) in [
        (String::new(), String::new()),
        (own("eu"), String::new()),
        (own("eu"), own("eu")),
    ] {
        let message = refused(&two(&a, &b));
        assert!(
            message.contains("prometheus_selector"),
            "{a} {b}: {message}"
        );
    }
    ConfigFile::from_yaml_str(&two(&own("eu"), &own("us"))).unwrap();
    refused(&yaml(&own("eu"), READ));
    refused(&yaml(
        ", prometheus_url: \"http://p\", prometheus_selector: { label: exported_namespace, value: eu }",
        READ,
    ));
}

/// Every server on one Loki or Prometheus is judged with all the others on
/// it: one common label, a value of its own each. Pairs alone pass `eu`, `us`,
/// `us`, whose last two would read the same data.
#[test]
fn a_shared_backend_is_checked_as_one_group() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let group = |backend: &str, selectors: &[Option<(&str, &str)>]| {
        let mut yaml = String::from("servers:\n");
        for (at, selector) in selectors.iter().enumerate() {
            let selector = selector.map_or(String::new(), |(label, value)| {
                format!(", {backend}_selector: {{ label: {label}, value: {value} }}")
            });
            yaml.push_str(&format!(
                "  - name: k{}\n    kind: kubernetes\n    host: k8s.internal\n    \
                 kubernetes: {{ ca_file: {ca}, token_file: /run/token, \
                 {backend}_url: \"http://shared:3100\"{selector} }}\n",
                // `k` first: the grant names it.
                if at == 0 {
                    String::new()
                } else {
                    at.to_string()
                }
            ));
        }
        yaml.push_str(&format!(
            "permissions:\n  - group: agents\n    grants:\n      - {{ {READ} }}\n"
        ));
        yaml
    };
    let on = |value| Some(("cluster", value));
    for backend in ["loki", "prometheus"] {
        for selectors in [
            vec![on("eu"), on("us"), on("us")],
            vec![on("eu"), on("us"), None],
            vec![on("eu"), Some(("region", "us"))],
        ] {
            let message = refused(&group(backend, &selectors));
            assert!(
                message.contains(&format!("{backend}_selector")),
                "{backend} {selectors:?}: {message}"
            );
        }
        let distinct = group(backend, &[on("eu"), on("us"), on("ap")]);
        ConfigFile::from_yaml_str(&distinct).unwrap_or_else(|err| panic!("{backend}: {err}"));
    }
}

/// Servers on one backend, `k` and `k1`, each with the keys of `extras` beside
/// its URL.
fn sharing(backend: &str, extras: &[&str]) -> String {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let mut yaml = String::from("servers:\n");
    for (at, extra) in extras.iter().enumerate() {
        // `k` first: the grant names it.
        let name = ["k", "k1"][at];
        yaml.push_str(&format!(
            "  - name: {name}\n    kind: kubernetes\n    host: k8s.internal\n    kubernetes: \
             {{ ca_file: {ca}, token_file: /run/token, {backend}_url: \"http://shared:3100\"\
             {extra} }}\n"
        ));
    }
    yaml + &format!("permissions:\n  - group: agents\n    grants:\n      - {{ {READ} }}\n")
}

/// The rules of Loki and Mimir, so that a refusal comes at the start and not
/// from the backend with every query.
#[test]
fn a_tenant_is_one_id_the_backend_takes() {
    let longest = "a".repeat(150);
    for backend in ["loki", "prometheus"] {
        let with = |tenant: &str| sharing(backend, &[&format!(", {backend}_tenant: {tenant}")]);
        for good in ["eu-1", "42", "\"A!-_.*'()z\"", "...", longest.as_str()] {
            ConfigFile::from_yaml_str(&with(good)).unwrap_or_else(|err| panic!("{good}: {err}"));
        }
        let too_long = "a".repeat(151);
        for bad in ["", ".", "..", "a b", "a/b", "a:b", "a\\nb", "é", &too_long] {
            let message = refused(&with(&format!("\"{bad}\"")));
            assert!(
                message.contains(&format!("`{backend}_tenant`")) && message.contains("1 to 150"),
                "{bad}: {message}"
            );
        }
        // Loki would read both, on a grant that names one cluster.
        let message = refused(&with("\"hunter2|b\""));
        assert!(
            message.contains("`|`") && message.contains("one server is one cluster"),
            "{message}"
        );
        assert!(!message.contains("hunter2"), "{message}");
        let message = refused(&yaml(&format!(", {backend}_tenant: eu"), READ));
        assert!(
            message.contains(&format!("needs a `{backend}_url`")),
            "{message}"
        );
    }
}

/// A Loki without tenants and a plain Prometheus ignore the header, and nothing
/// here can tell that they do: on tenants alone, two clusters would read each
/// other's data there. A tenant may stand beside a selector.
#[test]
fn a_tenant_does_not_replace_the_selector_of_a_shared_backend() {
    for backend in ["loki", "prometheus"] {
        let tenant = |id: &str| format!(", {backend}_tenant: {id}");
        let label =
            |value: &str| format!(", {backend}_selector: {{ label: cluster, value: {value} }}");
        let both = |id: &str, value: &str| tenant(id) + &label(value);
        for refusal in [
            [tenant("a"), tenant("b")],
            [tenant("a"), tenant("a")],
            [tenant("a"), String::new()],
            [tenant("a"), label("eu")],
            [both("a", "eu"), tenant("b")],
            [both("a", "eu"), both("b", "eu")],
        ] {
            let message = refused(&sharing(backend, &[&refusal[0], &refusal[1]]));
            for said in [
                format!("`k`, `k1` share one `{backend}_url`"),
                format!("give each a `{backend}_selector`"),
                format!("a `{backend}_tenant` does not replace it"),
                "ignores the header".to_owned(),
            ] {
                assert!(message.contains(&said), "{refusal:?}: {message}");
            }
        }
        for apart in [
            [both("a", "eu"), both("a", "us")],
            [both("a", "eu"), both("b", "us")],
            [both("a", "eu"), label("us")],
        ] {
            ConfigFile::from_yaml_str(&sharing(backend, &[&apart[0], &apart[1]]))
                .unwrap_or_else(|err| panic!("{apart:?}: {err}"));
        }
    }
}
