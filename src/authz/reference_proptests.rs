//! The evaluator against a second, plain reading of spec 06: every grant shape
//! (all seven actions, scopes, `except:`, expiry, both sources), held by
//! subjects and asked about targets that differ only in case, whitespace or a
//! look-alike character. The grants skip the boot checks on purpose: what boot
//! refuses must still give nothing here.

use std::sync::LazyLock;

use chrono::{DateTime, Duration, TimeZone, Utc};
use proptest::prelude::*;
use proptest::sample::{select, subsequence};

use super::proptest_support::{any_constraints, identity_in};
use super::{Decision, can_see_server_at, evaluate_effective_at, live_grants, subject_matches};
use crate::auth::{Identity, IdentityKind};
use crate::config::schema::Subject;
use crate::config::{Action, ConfigFile, Constraints, Grant, GrantScope, Permission, Server};

const ACTIONS: [Action; 7] = [
    Action::SchemaRead,
    Action::QueryRead,
    Action::QueryWrite,
    Action::HistoryRead,
    Action::ClusterRead,
    Action::ClusterAct,
    Action::Mint,
];
/// `prod` and what must not pass for it: other case, padding, a zero-width
/// space, a Cyrillic letter, a longer name, the wildcard itself.
const SERVERS: [&str; 7] = [
    "prod",
    "Prod",
    "prod ",
    "prod\u{200b}",
    "pr\u{043e}d",
    "prod2",
    "*",
];
const TARGETS: [&str; 6] = ["web", "Web", " web", "web2", "", "*"];
const GROUPS: [&str; 5] = ["ops", "Ops", "ops ", "/ops", "ops-eu"];
const SUBS: [&str; 3] = ["u-1", "U-1", "service:bot"];

/// A cluster, and a database server declaring `web` and `web2`.
static KINDS: LazyLock<(Server, Server)> = LazyLock::new(|| {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let yaml = format!(
        "servers:
  - name: cluster
    kind: kubernetes
    host: h
    kubernetes: {{ ca_file: {ca}, token_file: /run/token }}
  - {{ name: pg, kind: postgres, host: h, role: ro, password: pw, databases: [web, web2] }}
"
    );
    let mut config = ConfigFile::from_yaml_str(&yaml).expect("both kinds parse");
    (config.servers.remove(0), config.servers.remove(0))
});

fn now() -> DateTime<Utc> {
    Utc.timestamp_opt(1_800_000_000, 0).unwrap()
}

fn any_scope() -> impl Strategy<Value = Option<GrantScope>> {
    let names = subsequence(TARGETS.to_vec(), 0..=3);
    prop_oneof![
        Just(None),
        Just(Some(GrantScope::ClusterWide)),
        names.prop_map(|names| {
            let names = names.into_iter().map(str::to_string).collect();
            Some(GrantScope::Namespaces(names))
        }),
    ]
}

fn any_shape() -> impl Strategy<Value = Grant> {
    (
        select(SERVERS.to_vec()),
        select(TARGETS.to_vec()),
        select(ACTIONS.to_vec()),
        any_constraints(),
        any_scope(),
        subsequence(TARGETS.to_vec(), 0..=2),
        proptest::option::of(-1i64..=1),
    )
        .prop_map(
            |(server, database, action, constraints, scope, except, ends_in)| {
                let mut grant = Grant::new(server, database, action, constraints);
                grant.scope = scope;
                grant.except = except.into_iter().map(str::to_string).collect();
                grant.expires_at = ends_in.map(|seconds| now() + Duration::seconds(seconds));
                grant
            },
        )
}

fn any_subject() -> impl Strategy<Value = Subject> {
    prop_oneof![
        select(GROUPS.to_vec()).prop_map(|group| Subject::Group(group.into())),
        select(SUBS.to_vec()).prop_map(|sub| Subject::User(sub.into())),
    ]
}

fn any_blocks() -> impl Strategy<Value = Vec<Permission>> {
    let block = (any_subject(), proptest::collection::vec(any_shape(), 0..5))
        .prop_map(|(subject, grants)| Permission { subject, grants });
    proptest::collection::vec(block, 0..5)
}

fn any_caller() -> impl Strategy<Value = Identity> {
    let groups = subsequence(GROUPS.to_vec(), 0..=2);
    (groups, select(SUBS.to_vec()), any::<bool>()).prop_map(|(groups, sub, service)| {
        let mut caller = identity_in("");
        caller.groups = groups.into_iter().map(str::to_string).collect();
        caller.user_sub = sub.into();
        if service {
            caller.kind = IdentityKind::Service;
        }
        caller
    })
}

/// Spec 06 §Evaluation step 2: the caller's own blocks, and its DB grants.
fn held<'a>(caller: &Identity, blocks: &'a [Permission], db: &'a [Grant]) -> Vec<&'a Grant> {
    let mine = |block: &&Permission| match &block.subject {
        Subject::Group(group) => caller.groups.contains(group),
        Subject::User(sub) => caller.kind == IdentityKind::Sso && *sub == caller.user_sub,
    };
    let yaml = blocks.iter().filter(mine).flat_map(|block| &block.grants);
    yaml.chain(db).collect()
}

/// Step 3: which grants match, written as the spec's tables read.
fn matches(grant: &Grant, asked: Action, server: &str, target: &str) -> bool {
    use Action::*;
    if grant.expires_at.is_some_and(|at| at <= now()) {
        return false;
    }
    let granted_by: &[Action] = match asked {
        SchemaRead => &[SchemaRead, QueryRead, QueryWrite],
        QueryRead => &[QueryRead, QueryWrite],
        QueryWrite => &[QueryWrite],
        HistoryRead => &[HistoryRead],
        ClusterRead => &[ClusterRead],
        ClusterAct => &[ClusterAct],
        Mint => &[Mint],
    };
    if !granted_by.contains(&grant.action) {
        return false;
    }
    if matches!(asked, ClusterRead | ClusterAct | Mint) {
        let in_scope = match &grant.scope {
            None => false,
            Some(GrantScope::ClusterWide) => true,
            Some(GrantScope::Namespaces(names)) => {
                target != "*" && names.contains(&target.to_string())
            }
        };
        return server != "*" && grant.server == server && in_scope;
    }
    let database = match grant.database.as_str() {
        "*" => !grant.except.contains(&target.to_string()),
        name => name == target,
    };
    ["*", server].contains(&grant.server.as_str()) && database
}

/// Step 4: the tightest of each constraint over the matching grants.
fn expected(matching: &[&Grant]) -> Decision {
    if matching.is_empty() {
        return Decision::Deny;
    }
    let all = || matching.iter().map(|grant| &grant.constraints);
    let sources: std::collections::BTreeMap<_, _> = all()
        .flat_map(|c| c.reason_patterns.as_slice())
        .map(|pattern| (pattern.source(), pattern))
        .collect();
    Decision::Allow {
        constraints: Constraints {
            require_reason: all().any(|c| c.require_reason),
            reason_patterns: sources.into_values().cloned().collect(),
            row_limit: all().filter_map(|c| c.row_limit).min(),
            statement_timeout_ms: all().filter_map(|c| c.statement_timeout_ms).min(),
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    #[test]
    fn evaluation_is_exactly_what_the_spec_says(
        caller in any_caller(),
        blocks in any_blocks(),
        db in proptest::collection::vec(any_shape(), 0..4),
        action in select(ACTIONS.to_vec()),
        server in select(SERVERS.to_vec()),
        target in select(TARGETS.to_vec()),
    ) {
        let matching: Vec<&Grant> = held(&caller, &blocks, &db)
            .into_iter()
            .filter(|grant| matches(grant, action, server, target))
            .collect();
        prop_assert_eq!(
            evaluate_effective_at(&caller, action, (server, target), &blocks, &db, now()),
            expected(&matching),
        );
    }

    /// `list_servers` shows a server exactly when some call on it could be
    /// allowed: a grant that gives nothing reveals nothing, and nothing usable
    /// is hidden. Both kinds of server, both sources, expired grants among
    /// them.
    #[test]
    fn a_server_is_visible_exactly_when_something_on_it_is_allowed(
        caller in any_caller(),
        blocks in any_blocks(),
        db in proptest::collection::vec(any_shape(), 0..3),
        name in select(SERVERS.to_vec()),
        cluster in any::<bool>(),
    ) {
        // Boot refuses a server called `*`.
        prop_assume!(name != "*");
        let mut server = if cluster { &KINDS.0 } else { &KINDS.1 }.clone();
        server.name = name.into();
        // The namespaces a scope can list, or the databases declared.
        let targets: &[&str] = if cluster { &TARGETS } else { &["web", "web2"] };
        let usable = ACTIONS
            .into_iter()
            .filter(|action| action.is_named_only() == cluster)
            .any(|action| {
                targets.iter().any(|target| {
                    evaluate_effective_at(&caller, action, (name, target), &blocks, &db, now())
                        != Decision::Deny
                })
            });
        prop_assert_eq!(can_see_server_at(&caller, &server, &blocks, &db, now()), usable);
    }

    /// Writing an `expires_at` on grants of either source never allows a call
    /// that was refused without it, nor shows a server that was hidden.
    #[test]
    fn an_expiry_never_allows_what_was_refused_without_it(
        caller in any_caller(),
        blocks in any_blocks(),
        db in proptest::collection::vec(any_shape(), 0..4),
        action in select(ACTIONS.to_vec()),
        server in select(SERVERS.to_vec()),
        target in select(TARGETS.to_vec()),
    ) {
        let unlimited = |grant: &Grant| Grant { expires_at: None, ..grant.clone() };
        let blocks_without: Vec<Permission> = blocks
            .iter()
            .map(|block| Permission {
                subject: block.subject.clone(),
                grants: block.grants.iter().map(unlimited).collect(),
            })
            .collect();
        let db_without: Vec<Grant> = db.iter().map(unlimited).collect();
        let asked = (server, target);
        let with = evaluate_effective_at(&caller, action, asked, &blocks, &db, now());
        let without =
            evaluate_effective_at(&caller, action, asked, &blocks_without, &db_without, now());
        prop_assert!(with == Decision::Deny || without != Decision::Deny);

        let mut shown = KINDS.1.clone();
        shown.name = server.into();
        prop_assert!(
            !can_see_server_at(&caller, &shown, &blocks, &db, now())
                || can_see_server_at(&caller, &shown, &blocks_without, &db_without, now())
        );
    }

    /// Every reader starts from `live_grants`, so a refusal, a tool list or a
    /// server list built on it is the same whether or not anyone else holds
    /// anything: it cannot tell the caller that another grant exists.
    #[test]
    fn other_callers_grants_leave_no_trace(caller in any_caller(), blocks in any_blocks()) {
        let own: Vec<Permission> = blocks
            .iter()
            .filter(|block| subject_matches(&block.subject, &caller))
            .cloned()
            .collect();
        let read = |blocks: &[Permission]| -> Vec<String> {
            live_grants(&caller, blocks, &[], now()).map(|held| format!("{held:?}")).collect()
        };
        prop_assert_eq!(read(&blocks), read(&own));
    }
}
