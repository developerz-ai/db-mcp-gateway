//! `cluster_read`, `cluster_act` and `mint`: only a grant that names the
//! action, the server and a scope reaches them, and no further than that
//! scope. The grants here are built by hand, past the boot checks, so the
//! evaluator is shown to hold on its own.

use crate::auth::{Identity, IdentityKind, SessionId};
use crate::config::{Action, Constraints, Grant, GrantScope, Permission};

use super::*;

const NAMED: [Action; 3] = [Action::ClusterRead, Action::ClusterAct, Action::Mint];
const DATABASE: [Action; 4] = [
    Action::SchemaRead,
    Action::QueryRead,
    Action::QueryWrite,
    Action::HistoryRead,
];

fn caller() -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".into(),
        user_email: "u@example.com".into(),
        groups: vec!["g".into()],
        issued_at: chrono::Utc::now(),
        kind: IdentityKind::Sso,
    }
}

fn scoped(server: &str, action: Action, scope: GrantScope) -> Grant {
    let mut grant = Grant::new(server, "", action, Constraints::default());
    grant.scope = Some(scope);
    grant
}

fn namespaces(names: &[&str]) -> GrantScope {
    GrantScope::Namespaces(names.iter().map(|n| n.to_string()).collect())
}

fn allowed(grants: Vec<Grant>, action: Action, server: &str, target: &str) -> bool {
    let permissions = [Permission {
        subject: Subject::Group("g".into()),
        grants,
    }];
    evaluate(&caller(), action, server, target, &permissions) != Decision::Deny
}

#[test]
fn a_wildcard_grant_covers_none_of_the_three() {
    for asked in NAMED {
        for target in ["web", CLUSTER_WIDE_TARGET, "app"] {
            for held in DATABASE.into_iter().chain(NAMED) {
                let mut wildcard = Grant::new("*", "*", held, Constraints::default());
                assert!(
                    !allowed(vec![wildcard.clone()], asked, "k", target),
                    "{held:?}"
                );
                wildcard.scope = Some(GrantScope::ClusterWide);
                assert!(
                    !allowed(vec![wildcard.clone()], asked, "k", target),
                    "{held:?}"
                );
                // Nor does a server that calls itself `*` make it literal.
                assert!(!allowed(vec![wildcard], asked, "*", target), "{held:?}");
            }
            // Every database action, wildcard database, on the server itself.
            let named: Vec<Grant> = DATABASE
                .into_iter()
                .map(|held| Grant::new("k", "*", held, Constraints::default()))
                .collect();
            assert!(!allowed(named, asked, "k", target), "{asked:?}");
        }
    }
}

#[test]
fn none_of_the_three_gives_another_or_any_database_action() {
    for held in NAMED {
        let grant = || vec![scoped("k", held, GrantScope::ClusterWide)];
        for asked in NAMED.into_iter().chain(DATABASE) {
            assert_eq!(
                allowed(grant(), asked, "k", "web"),
                asked == held,
                "{held:?} {asked:?}"
            );
        }
        assert!(!allowed(grant(), held, "other", "web"));
    }
}

#[test]
fn a_namespace_list_reaches_its_namespaces_and_nothing_cluster_scoped() {
    for action in NAMED {
        let grant = || vec![scoped("k", action, namespaces(&["web"]))];
        assert!(allowed(grant(), action, "k", "web"));
        for outside in ["other", "web2", "", "Web", CLUSTER_WIDE_TARGET] {
            assert!(!allowed(grant(), action, "k", outside), "{outside:?}");
        }
        // A list that smuggles the wildcard past boot still lists names.
        let smuggled = vec![scoped("k", action, namespaces(&["*"]))];
        assert!(!allowed(smuggled.clone(), action, "k", CLUSTER_WIDE_TARGET));
        assert!(!allowed(smuggled, action, "k", "web"));
    }
}

#[test]
fn a_grant_without_a_scope_gives_nothing() {
    for action in NAMED {
        let bare = Grant::new("k", "app", action, Constraints::default());
        assert!(!allowed(vec![bare], action, "k", "app"));
    }
}

/// The tightest constraint of the grants that match this namespace applies;
/// one for another namespace adds nothing.
#[test]
fn constraints_merge_across_the_grants_that_match() {
    let with_limit = |names: &[&str], row_limit| {
        let mut grant = scoped("k", Action::ClusterRead, namespaces(names));
        grant.constraints.row_limit = Some(row_limit);
        grant
    };
    let permissions = [Permission {
        subject: Subject::Group("g".into()),
        grants: vec![
            with_limit(&["web"], 50),
            with_limit(&["web", "api"], 20),
            with_limit(&["other"], 1),
        ],
    }];
    let decision = evaluate(&caller(), Action::ClusterRead, "k", "web", &permissions);
    let Decision::Allow { constraints } = decision else {
        panic!("web is granted");
    };
    assert_eq!(constraints.row_limit, Some(20));
}
