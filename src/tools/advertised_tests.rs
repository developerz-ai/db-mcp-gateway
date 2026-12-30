//! Which `tools/list` a caller is answered, from who it is and its YAML grants.

use chrono::Utc;
use serde_json::{Value, json};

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
        .map(|t| t.tool.name)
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

/// `prod` holds two databases, `lab` and `docs` one each; `grants` is what
/// group `g` holds there.
fn granted(grants: &str, rest: &str) -> ConfigFile {
    let server = |name: &str, kind: &str, databases: &[&str]| {
        let each = databases.iter().map(|db| {
            let writes = match kind {
                "postgres" => ", write_role: rw, write_password: pw",
                _ => "",
            };
            format!("      - {{ name: {db}, role: ro, password: pw{writes} }}\n")
        });
        let each: String = each.collect();
        format!("  - name: {name}\n    kind: {kind}\n    host: h.invalid\n    databases:\n{each}")
    };
    let servers = [
        server("prod", "postgres", &["app", "billing"]),
        server("lab", "postgres", &["one"]),
        server("docs", "mongo", &["content"]),
    ]
    .concat();
    let yaml =
        format!("servers:\n{servers}permissions:\n  - group: g\n    grants:\n{grants}{rest}");
    ConfigFile::from_yaml_str(&yaml).unwrap_or_else(|err| panic!("{err}\n{yaml}"))
}

fn grant(server: &str, database: &str, action: &str, needs_reason: bool) -> String {
    format!(
        "      - {{ server: \"{server}\", database: \"{database}\", action: {action}, \
         constraints: {{ require_reason: {needs_reason} }} }}\n"
    )
}

/// `tool`'s `inputSchema` as a member of `g` gets it over the wire.
fn schema_for(config: &ConfigFile, kind: IdentityKind, tool: &str) -> Value {
    let list = advertised_extra(Some(&caller(&["g"], kind)), config);
    let list = serde_json::to_value(&list).expect("serializes");
    let tools = list["tools"].as_array().expect("tools");
    let found = tools.iter().find(|entry| entry["name"] == tool);
    found.unwrap_or_else(|| panic!("{tool} is listed"))["inputSchema"].clone()
}

/// Whether `reason` is in `required`, and what its description says.
fn reason_of(schema: &Value) -> (bool, String) {
    let required = schema["required"].as_array().expect("required");
    let said = &schema["properties"]["reason"]["description"];
    let said = said.as_str().expect("described").to_owned();
    (required.contains(&json!("reason")), said)
}

fn reason_for(config: &ConfigFile, kind: IdentityKind, tool: &str) -> (bool, String) {
    reason_of(&schema_for(config, kind, tool))
}

const LISTED: &str = "Why you call; a grant can require a reason and specify its format.";

#[test]
fn pattern_only_discovery_requires_a_reason_where_the_pattern_applies() {
    let patterned = "      - { server: prod, database: app, action: query_read, constraints: { reason_pattern: '^INC-' } }\n";
    let always = granted(patterned, "");
    assert!(reason_for(&always, IdentityKind::Service, "run_query").0);
    let mixed = granted(
        &(patterned.to_owned() + &grant("lab", "one", "query_read", false)),
        "",
    );
    assert_eq!(
        reason_for(&mixed, IdentityKind::Service, "run_query"),
        (false, "Why you call; required on: prod.".into())
    );
}

#[test]
fn a_reason_every_grant_demands_is_required_in_the_schema() {
    let grants = grant("prod", "*", "query_read", true) + &grant("docs", "*", "query_read", true);
    let config = granted(&grants, "");
    for tool in ["run_query", "sample_table", "describe_schema", "explain"] {
        let asked = reason_for(&config, IdentityKind::Service, tool);
        assert_eq!(asked, (true, "Why you call; required.".into()), "{tool}");
    }
    // No grant unlocks this one, so none demands anything of it.
    let history = reason_for(&config, IdentityKind::Service, "get_query_history");
    assert_eq!(history, (false, LISTED.into()));
}

#[test]
fn a_reason_some_grants_demand_names_their_servers_and_no_other() {
    let grants = [
        grant("prod", "app", "query_read", true),
        grant("prod", "billing", "query_read", true),
        grant("lab", "*", "query_read", true),
        grant("docs", "*", "query_read", false),
    ]
    .concat();
    let config = granted(&grants, "");
    let some = |servers: &str| (false, format!("Why you call; required on: {servers}."));
    let said = reason_for(&config, IdentityKind::Service, "run_query");
    assert_eq!(said, some("prod, lab"));
    // `docs` has no explain: both servers that do demand one.
    let said = reason_for(&config, IdentityKind::Service, "explain");
    assert_eq!(said, (true, "Why you call; required.".into()));

    // One of two databases of the same server.
    let grants =
        grant("prod", "app", "query_read", true) + &grant("prod", "billing", "query_read", false);
    let config = granted(&grants, "");
    let said = reason_for(&config, IdentityKind::Service, "run_query");
    assert_eq!(said, some("prod"));
}

/// The strictest of the grants on one database is what a call is held to, and
/// each tool is judged by its own action.
#[test]
fn a_tool_follows_the_merged_constraints_of_its_action() {
    let grants = [
        grant("lab", "one", "query_read", false),
        grant("lab", "one", "query_read", true),
        grant("lab", "one", "query_write", false),
        grant("lab", "one", "history_read", false),
    ]
    .concat();
    let config = granted(&grants, "");
    for (tool, needed) in [
        ("run_query", true),
        ("advance_fence", false),
        ("get_query_history", false),
    ] {
        let (required, said) = reason_for(&config, IdentityKind::Service, tool);
        assert_eq!(required, needed, "{tool}: {said}");
    }
}

/// A person's DB grants are not read here, and one could waive the reason on
/// another database. Without a store there are none.
#[test]
fn a_person_who_may_hold_store_grants_is_told_nothing_for_certain() {
    let grants = grant("*", "*", "query_read", true);
    let said = reason_for(&granted(&grants, ""), IdentityKind::Sso, "run_query");
    assert_eq!(said, (false, LISTED.into()));

    let without = granted(&grants, "permissions_store: { driver: none }\n");
    let (required, _) = reason_for(&without, IdentityKind::Sso, "run_query");
    assert!(required);
}

#[test]
fn the_servers_named_are_bounded() {
    let demand = |servers| Demand {
        needed_on: servers,
        waived: true,
    };
    let few = demand(vec!["a", "b", "c", "d", "e"]);
    assert_eq!(few.rule(), ReasonRule::On("a, b, c, d, e".into()));
    let many = demand(vec!["a", "b", "c", "d", "e", "f", "g"]);
    assert_eq!(
        many.rule(),
        ReasonRule::On("a, b, c, d, e and 2 more".into())
    );
}

/// A cluster `name` with a Loki and a Prometheus of its own.
fn cluster(name: &str) -> String {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    format!(
        "  - name: {name}\n    kind: kubernetes\n    host: k8s.internal\n    \
         kubernetes: {{ ca_file: {ca}, token_file: /run/token, loki_url: \"http://loki-{name}\", \
         prometheus_url: \"http://prom-{name}\" }}\n"
    )
}

/// Clusters `k` and `j`, and what group `g` holds there.
fn clusters(grants: &str) -> ConfigFile {
    let yaml = format!(
        "servers:\n{}{}permissions:\n  - group: g\n    grants:\n{grants}",
        cluster("k"),
        cluster("j")
    );
    ConfigFile::from_yaml_str(&yaml).expect("yaml parses")
}

const ON_WEB: &str = "      - { server: k, action: cluster_read, scope: { namespaces: [web] } }\n";

#[test]
fn ten_thousand_namespace_grants_are_listed_once_without_quadratic_work() {
    let mut config = clusters(ON_WEB);
    let template = config.permissions[0].grants[0].clone();
    config.permissions[0].grants = (0..10_000)
        .map(|i| {
            let mut grant = template.clone();
            grant.scope = Some(GrantScope::Namespaces(vec![format!("ns-{i}")]));
            grant.constraints.require_reason = true;
            grant
        })
        .collect();
    let duplicate = config.permissions[0].grants[0].clone();
    config.permissions[0].grants.push(duplicate);
    let identity = caller(&["g"], IdentityKind::Service);
    let start = std::time::Instant::now();
    let list = advertised_extra(Some(&identity), &config);
    assert!(list.tools.iter().any(|tool| tool.tool.name == "k8s_get"));
    // Generous even for debug builds, but not for 100 million grant visits.
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    let scopes = reason_demands(&identity, &config);
    assert_eq!(
        scopes.len(),
        10_000,
        "one merged demand per reachable scope"
    );
    assert!(scopes.iter().all(|scope| scope.require_reason));
}

#[test]
fn ten_thousand_allowlisted_namespaces_do_not_rescan_the_allowlists() {
    let mut config = clusters(ON_WEB);
    let target = config.servers[0].kubernetes.as_mut().unwrap();
    target.mint_service_accounts = serde_json::from_value(json!(
        (0..10_000)
            .map(|i| json!({ "namespace": format!("ns-{i}"), "name": "reader" }))
            .collect::<Vec<_>>()
    ))
    .unwrap();
    target.job_run = serde_json::from_value(json!(
        (0..10_000)
            .map(|i| json!({ "namespace": format!("ns-{i}"), "cronjob": "report" }))
            .collect::<Vec<_>>()
    ))
    .unwrap();
    let template = config.permissions[0].grants[0].clone();
    config.permissions[0].grants = [Action::Mint, Action::ClusterAct]
        .into_iter()
        .map(|action| {
            let mut grant = template.clone();
            grant.action = action;
            grant.scope = Some(GrantScope::ClusterWide);
            grant.constraints.require_reason = true;
            grant
        })
        .collect();
    let identity = caller(&["g"], IdentityKind::Service);
    let start = std::time::Instant::now();
    let list = advertised_extra(Some(&identity), &config);
    for name in ["mint_kube_token", "job_run"] {
        let tool = list
            .tools
            .iter()
            .find(|tool| tool.tool.name == name)
            .unwrap();
        let schema = serde_json::to_value(tool).unwrap();
        assert!(reason_of(&schema["inputSchema"]).0, "{name}");
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(1),
        "tools/list took {:?}, allowlists must not be scanned per namespace",
        start.elapsed()
    );
}

#[test]
fn allowlisted_tools_only_consider_the_namespaces_they_can_reach() {
    for (namespace, required) in [("web", true), ("other", false)] {
        let server = cluster("k").replace(
            "token_file: /run/token,",
            "token_file: /run/token, mint_service_accounts: [{ namespace: web, name: reader }],",
        );
        let yaml = format!(
            "servers:\n{server}permissions:\n  - group: g\n    grants:\n      \
             - {{ server: k, action: mint, scope: cluster_wide }}\n      \
             - {{ server: k, action: mint, scope: {{ namespaces: [{namespace}] }}, constraints: {{ reason_pattern: '^INC-' }} }}\n"
        );
        let config = ConfigFile::from_yaml_str(&yaml).expect("yaml parses");
        assert_eq!(
            reason_for(&config, IdentityKind::Service, "mint_kube_token").0,
            required
        );
    }
}

#[test]
fn indexed_scope_reasons_match_authorization_for_live_matching_grants() {
    let mut config = clusters(ON_WEB);
    let template = config.permissions[0].grants[0].clone();
    for action in [Action::ClusterRead, Action::ClusterAct, Action::Mint] {
        for (scope, needed, expired) in [
            (GrantScope::ClusterWide, false, false),
            (GrantScope::Namespaces(vec!["web".into()]), true, false),
            (GrantScope::Namespaces(vec!["other".into()]), true, true),
        ] {
            let mut grant = template.clone();
            grant.action = action;
            grant.scope = Some(scope);
            grant.constraints.require_reason = needed;
            grant.expires_at = expired.then(|| Utc::now() - chrono::Duration::seconds(1));
            config.permissions[0].grants.push(grant);
        }
    }
    let mut unheld = config.permissions[0].clone();
    unheld.subject = crate::config::schema::Subject::Group("not-held".into());
    for grant in &mut unheld.grants {
        grant.constraints.require_reason = true;
    }
    config.permissions.push(unheld);
    for kind in [IdentityKind::Sso, IdentityKind::Service] {
        let identity = caller(&["g"], kind);
        let scopes = reason_demands(&identity, &config);
        assert_eq!(scopes.len(), if kind == IdentityKind::Sso { 2 } else { 6 });
        for scope in scopes {
            let action = match scope.action {
                "cluster_read" => Action::ClusterRead,
                "cluster_act" => Action::ClusterAct,
                "mint" => Action::Mint,
                _ => panic!("not a cluster action"),
            };
            let namespace = match &scope.scope {
                GrantScope::ClusterWide => crate::authz::CLUSTER_WIDE_TARGET,
                GrantScope::Namespaces(names) => &names[0],
            };
            let crate::authz::Decision::Allow { constraints } = crate::authz::evaluate(
                &identity,
                action,
                &scope.server,
                namespace,
                &config.permissions,
            ) else {
                panic!("advertised scope must be allowed");
            };
            assert_eq!(
                scope.require_reason,
                constraints.requires_reason() || action == Action::ClusterAct
            );
        }
    }
}

#[test]
fn overlapping_cluster_scopes_cannot_waive_a_reason() {
    for constraint in ["reason_pattern: '^INC-'", "require_reason: true"] {
        for scope in ["cluster_wide", "{ namespaces: [web] }"] {
            let strict = format!(
                "      - {{ server: k, action: cluster_read, scope: {scope}, constraints: {{ {constraint} }} }}\n"
            );
            let config = clusters(&format!("{ON_WEB}{strict}"));
            for kind in [IdentityKind::Sso, IdentityKind::Service] {
                for tool in ["k8s_get", "k8s_logs", "logs_query", "metrics_query"] {
                    assert!(reason_for(&config, kind, tool).0, "{scope}: {tool}");
                }
            }
        }
    }
}

#[test]
fn a_cluster_scope_with_an_unconstrained_namespace_can_waive_a_reason() {
    let strict = "      - { server: k, action: cluster_read, scope: { namespaces: [web] }, constraints: { reason_pattern: '^INC-' } }\n";
    let other = ON_WEB.replace("[web]", "[web, other]");
    let wide = ON_WEB.replace("{ namespaces: [web] }", "cluster_wide");
    for relaxed in [other, wide] {
        let config = clusters(&format!("{strict}{relaxed}"));
        assert_eq!(
            reason_for(&config, IdentityKind::Service, "k8s_get"),
            (false, "Why you call; required on: k.".into())
        );
    }
}

/// Cluster grants live in the YAML alone, so this holds for a person too.
#[test]
fn a_namespace_no_call_can_do_without_is_required() {
    let config = clusters(ON_WEB);
    for (tool, required) in [
        ("k8s_get", json!(["server", "resource", "namespace"])),
        ("k8s_events", json!(["server", "namespace"])),
        ("k8s_top", json!(["server", "namespace"])),
        ("k8s_logs", json!(["server", "namespace", "pod"])),
        // A matcher may name the namespace of these two.
        ("logs_query", json!(["server"])),
        ("metrics_query", json!(["server", "metric"])),
    ] {
        for kind in [IdentityKind::Sso, IdentityKind::Service] {
            let schema = schema_for(&config, kind, tool);
            assert_eq!(schema["required"], required, "{tool}");
            // Free query text needs a cluster_wide grant.
            assert!(schema["properties"].get("query").is_none(), "{tool}");
            assert!(!schema.to_string().contains("cluster_wide"), "{tool}");
            let a_matcher = json!({
                "required": ["matchers"],
                "properties": { "matchers": { "minItems": 1 } }
            });
            let unless_matched = tool
                .ends_with("_query")
                .then(|| json!([a_matcher, { "required": ["namespace"] }]));
            let conditional = schema
                .get("if")
                .map(|_| json!([schema["if"], schema["else"]]));
            assert_eq!(conditional, unless_matched, "{tool}");
            assert!(schema.get("then").is_none(), "{tool}");
        }
    }
}

#[test]
fn one_cluster_wide_grant_keeps_the_namespace_optional() {
    let wide = "      - { server: j, action: cluster_read, scope: cluster_wide }\n";
    let config = clusters(&format!("{ON_WEB}{wide}"));
    let schema = schema_for(&config, IdentityKind::Service, "k8s_events");
    assert_eq!(schema["required"], json!(["server"]));
    let schema = schema_for(&config, IdentityKind::Service, "logs_query");
    assert!(schema["properties"].get("query").is_some());
}

#[test]
fn a_cluster_grants_reason_is_told_a_person_too() {
    let strict = ON_WEB.replace(" }\n", ", constraints: { require_reason: true } }\n");
    let config = clusters(&strict);
    for kind in [IdentityKind::Sso, IdentityKind::Service] {
        let (required, _) = reason_for(&config, kind, "k8s_logs");
        assert!(required);
    }
    let elsewhere = ON_WEB.replace("server: k", "server: j");
    let config = clusters(&format!("{strict}{elsewhere}"));
    let said = reason_for(&config, IdentityKind::Sso, "k8s_logs");
    assert_eq!(said, (false, "Why you call; required on: k.".into()));
}
