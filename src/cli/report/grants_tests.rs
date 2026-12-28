use chrono::Duration;
use db_mcp_gateway::config::Constraints;
use db_mcp_gateway::mcp::protocol::{CLUSTER_TOOLS_LIST, TOOLS_LIST};
use db_mcp_gateway::tools::{LIST_DATABASES, LIST_SERVERS, WHOAMI};
use sqlx::types::Json;
use uuid::Uuid;

use super::*;

const SERVERS: &str = "
servers:
  - name: prod
    kind: postgres
    host: db.example.internal
    tls: insecure
    databases:
      - { name: app, role: ro, password: p, write_role: rw, write_password: p }
      - { name: billing, role: ro, password: p }
      - { name: secrets, role: ro, password: p }
  - name: cluster
    kind: kubernetes
    host: k8s.example.internal
    kubernetes:
      ca_file: tests/data/test_ca.pem
      token_file: /run/secrets/token
";

fn config(permissions: &str) -> ConfigFile {
    ConfigFile::from_yaml_str(&format!("{SERVERS}permissions:\n{permissions}")).unwrap()
}

fn call(user_sub: &str, groups: &[&str], tool: &str, target: (&str, &str)) -> Use {
    Use {
        user_sub: user_sub.into(),
        groups: Some(Json(groups.iter().map(ToString::to_string).collect())),
        tool: tool.into(),
        server_name: target.0.into(),
        database_name: Some(target.1.into()),
        access: matches!(tool, RUN_QUERY | EXPLAIN).then(|| "read".into()),
        sampled: false,
        first_at: Utc::now(),
    }
}

/// Each listed grant and what it was used for, in the report's order.
fn verdicts(
    config: &ConfigFile,
    stored: BTreeMap<String, Stored>,
    calls: &[Use],
) -> Vec<(String, Option<&'static str>)> {
    let mut review = Review::of(config, stored);
    for used in calls {
        review.note(used);
    }
    let listed = review.finish(Vec::new()).unneeded.items.into_iter();
    listed.map(|held| (held.grant, held.used_for)).collect()
}

fn yaml_verdicts(permissions: &str, calls: &[Use]) -> Vec<(String, Option<&'static str>)> {
    verdicts(&config(permissions), BTreeMap::new(), calls)
}

fn entry(index: usize) -> String {
    format!("permissions[0].grants[{index}]")
}

/// One action for every tool this build has: a tool that is not known here is
/// taken for another release's, and credits whatever its caller holds.
#[test]
fn every_advertised_tool_is_known() {
    let tools = TOOLS_LIST.tools.iter().chain(&CLUSTER_TOOLS_LIST.tools);
    for tool in tools {
        let needs = may_need(&call("u", &[], tool.name, ("prod", "app")));
        let whoever_asks = [LIST_SERVERS, WHOAMI].contains(&tool.name);
        assert_eq!(needs.len(), usize::from(!whoever_asks), "{}", tool.name);
    }
}

/// What a row leaves open is no ground to remove a grant.
#[test]
fn a_call_that_does_not_say_what_it_needed_credits_all_it_may_have() {
    let grants = "  - group: ops
    grants:
      - { server: prod, database: app, action: schema_read }
      - { server: prod, database: app, action: query_read }
      - { server: prod, database: app, action: query_write }
      - { server: prod, database: billing, action: query_read }
  - group: others
    grants: [{ server: prod, database: app, action: query_read }]
";
    let at = |tool| call("u", &["ops"], tool, ("prod", "app"));
    let others = ("permissions[1].grants[0]".to_string(), None);
    let lesser = |index, action| (entry(index), Some(action));

    // No intent says whether the statement was a write.
    let mut query = at(RUN_QUERY);
    query.access = None;
    assert_eq!(
        yaml_verdicts(grants, &[query]),
        [(entry(0), None), (entry(3), None), others.clone()]
    );
    // The row of an abandoned call names no group.
    let mut lost = at(RUN_QUERY);
    lost.groups = None;
    assert_eq!(
        yaml_verdicts(grants, &[lost]),
        [(entry(0), None), (entry(3), None), lesser(2, "query_read")]
    );
    // A tool of another release.
    assert_eq!(
        yaml_verdicts(grants, &[at("a_tool_that_was")]),
        [(entry(3), None), others.clone()]
    );
    // The listing of a server shows every database `schema_read` covers there.
    let mut listing = at(LIST_DATABASES);
    listing.database_name = None;
    assert_eq!(
        yaml_verdicts(grants, &[listing]),
        [
            others,
            lesser(1, "schema_read"),
            lesser(2, "schema_read"),
            lesser(3, "schema_read"),
        ]
    );
}

/// `detail: full` on Mongo reads documents, which `schema_read` does not cover.
#[test]
fn a_schema_read_from_documents_needs_query_read() {
    let grants = "  - group: ops
    grants: [{ server: prod, database: app, action: query_read }]
";
    let mut described = call("u", &["ops"], DESCRIBE_SCHEMA, ("prod", "app"));
    assert_eq!(
        yaml_verdicts(grants, std::slice::from_ref(&described)),
        [(entry(0), Some("schema_read"))]
    );
    described.sampled = true;
    assert_eq!(yaml_verdicts(grants, &[described]), []);
}

#[test]
fn a_call_needs_every_grant_that_covers_it_and_no_other() {
    let grants = "  - group: ops
    grants:
      - { server: prod, database: app, action: schema_read }
      - { server: prod, database: app, action: query_read }
      - { server: prod, database: '*', except: [secrets], action: query_read }
      - { server: prod, database: billing, action: query_read }
      - { server: prod, database: app, action: history_read }
";
    let query = |database| call("u", &["ops"], RUN_QUERY, ("prod", database));

    // `schema_read` allows no query, a wildcard covers what a name does.
    assert_eq!(
        yaml_verdicts(grants, &[query("app")]),
        [(entry(0), None), (entry(3), None), (entry(4), None)]
    );
    // The wildcard leaves out `secrets`.
    let all = (0..5).map(|index| (entry(index), None));
    assert!(
        yaml_verdicts(grants, &[query("secrets")])
            .into_iter()
            .eq(all)
    );
}

#[test]
fn a_grant_wider_than_its_calls_says_what_would_do() {
    let grants = "  - group: ops
    grants:
      - { server: prod, database: app, action: query_write }
      - { server: prod, database: billing, action: query_read }
";
    let at = |tool, database| call("u", &["ops"], tool, ("prod", database));
    let reads = [
        at(DESCRIBE_SCHEMA, "billing"),
        at(RUN_QUERY, "app"),
        at(DESCRIBE_SCHEMA, "app"),
    ];
    assert_eq!(
        yaml_verdicts(grants, &reads),
        [
            (entry(0), Some("query_read")),
            (entry(1), Some("schema_read"))
        ]
    );
    // An `explain` of a write needs `query_write`, as the write does.
    let mut plan = at(EXPLAIN, "app");
    plan.access = Some("write".into());
    assert_eq!(yaml_verdicts(grants, &[plan]), [(entry(1), None)]);
}

#[test]
fn a_grant_is_credited_to_its_own_subject_only() {
    let grants = "  - group: ops
    grants: [{ server: prod, database: app, action: query_read }]
  - user: alice
    grants: [{ server: prod, database: app, action: query_read }]
  - user: service:bot
    grants: [{ server: prod, database: app, action: query_read }]
";
    let query = |sub, groups: &[&str]| call(sub, groups, RUN_QUERY, ("prod", "app"));
    let block = |index| (format!("permissions[{index}].grants[0]"), None);
    assert_eq!(
        yaml_verdicts(grants, &[query("alice", &["other"])]),
        [block(0), block(2)]
    );
    // A service account is its one group; no `user:` block is about it.
    assert_eq!(
        yaml_verdicts(grants, &[query("service:bot", &["ops"])]),
        [block(1), block(2)]
    );
}

#[test]
fn an_expired_grant_was_needed_by_a_call_before_its_end() {
    let grants = "  - group: ops
    grants:
      - { server: prod, database: app, action: query_read, expires_at: 2026-01-10T00:00:00Z }
";
    let end: DateTime<Utc> = "2026-01-10T00:00:00Z".parse().unwrap();
    let mut used = call("u", &["ops"], RUN_QUERY, ("prod", "app"));
    used.first_at = end - Duration::seconds(1);
    assert_eq!(yaml_verdicts(grants, std::slice::from_ref(&used)), []);
    used.first_at = end;
    assert_eq!(yaml_verdicts(grants, &[used]), [(entry(0), None)]);
}

#[test]
fn a_cluster_grant_is_used_within_its_scope() {
    let grants = "  - group: ops
    grants:
      - { server: cluster, action: cluster_read, scope: { namespaces: [web] } }
      - { server: cluster, action: cluster_read, scope: cluster_wide }
      - { server: cluster, action: cluster_act, scope: { namespaces: [web] } }
      - { server: prod, database: '*', action: query_read }
";
    let read = |namespace| call("service:bot", &["ops"], "k8s_get", ("cluster", namespace));
    assert_eq!(
        yaml_verdicts(grants, &[read("web")]),
        [(entry(2), None), (entry(3), None)]
    );
    assert_eq!(
        yaml_verdicts(grants, &[read("*")]),
        [(entry(0), None), (entry(2), None), (entry(3), None)]
    );
}

#[test]
fn a_store_grant_is_credited_to_its_holder() {
    let config = config("  []");
    let (used, unused, bobs) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
    let grant = |database| Grant::new("prod", database, Action::QueryRead, Constraints::default());
    let stored = BTreeMap::from([
        (
            "alice".to_string(),
            Stored {
                ids: vec![unused, used],
                grants: vec![grant("billing"), grant("app")],
            },
        ),
        (
            "bob".to_string(),
            Stored {
                ids: vec![bobs],
                grants: vec![grant("app")],
            },
        ),
    ]);
    let calls = [call("alice", &[], SAMPLE_TABLE, ("prod", "app"))];
    assert_eq!(
        verdicts(&config, stored, &calls),
        [(unused.to_string(), None), (bobs.to_string(), None)]
    );
}

#[test]
fn a_long_list_is_cut_and_says_so() {
    let grants: String = (0..SHOWN + 5)
        .map(|n| format!("      - {{ server: prod, database: app, action: query_read }} # {n}\n"))
        .collect();
    let config = config(&format!("  - group: ops\n    grants:\n{grants}"));
    let review = Review::of(&config, BTreeMap::new()).finish(Vec::new());
    let listed = review.unneeded;
    assert_eq!((listed.items.len(), listed.total), (SHOWN, SHOWN + 5));
    assert!(listed.cut);
}
