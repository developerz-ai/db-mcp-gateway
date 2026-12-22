//! What a refusal tells: the caller's own grants, as `list_servers` shows
//! them, and nothing else.

use chrono::Utc;

use super::*;
use crate::auth::{IdentityKind, SessionId};

/// `mine` holds namespaces of `k` and all of `j`; `others` hold what `mine`
/// must not learn of.
fn config() -> ConfigFile {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    let server = |name: &str| {
        format!(
            "  - {{ name: {name}, kind: kubernetes, host: {name}.invalid, kubernetes: {{ ca_file: \
             {ca}, token_file: /run/token }} }}\n"
        )
    };
    let grant = |server: &str, action: &str, scope: &str| {
        format!("      - {{ server: {server}, action: {action}, scope: {scope} }}\n")
    };
    let mine = [
        grant("k", "cluster_read", "{ namespaces: [web, api] }"),
        grant("k", "cluster_read", "{ namespaces: [api, jobs] }"),
        grant("j", "cluster_read", "cluster_wide"),
        grant("k", "cluster_act", "{ namespaces: [acts] }"),
    ];
    let others = [
        grant("k", "cluster_read", "{ namespaces: [hidden-ns] }"),
        grant("hidden-server", "cluster_read", "cluster_wide"),
    ];
    let yaml = format!(
        "servers:\n{}{}{}permissions:\n  - group: mine\n    grants:\n{}  - group: others\n    \
         grants:\n{}",
        server("k"),
        server("j"),
        server("hidden-server"),
        mine.concat(),
        others.concat(),
    );
    ConfigFile::from_yaml_str(&yaml).expect("yaml parses")
}

fn caller(group: &str, kind: IdentityKind) -> Identity {
    Identity {
        session_id: SessionId::new(),
        user_sub: "u".into(),
        user_email: "u@example.com".into(),
        groups: vec![group.into()],
        issued_at: Utc::now(),
        kind,
    }
}

fn read_denied(group: &str, server: &str, reach: Reach) -> (String, &'static str) {
    let caller = caller(group, IdentityKind::Service);
    denial(&caller, &config(), Action::ClusterRead, server, reach)
}

#[test]
fn a_refusal_lists_the_namespaces_the_caller_holds_there() {
    let covered = "web, api, jobs";
    let (message, hint) = read_denied("mine", "k", Reach::Namespace);
    assert!(message.ends_with(covered), "{message}");
    assert_eq!(hint, HINT_NAMESPACE);
    for whole in [&EVERY_NAMESPACE, &NO_NAMESPACE, &FREE_QUERY] {
        let (message, hint) = read_denied("mine", "k", Reach::Cluster(whole));
        assert!(message.starts_with(whole.why), "{message}");
        assert!(message.contains("cluster_wide"), "{message}");
        assert!(message.ends_with(covered), "{message}");
        assert_eq!(hint, whole.hint);
    }
}

/// A server that does not exist, one that exists and the caller has nothing
/// on: the same words, which name neither.
#[test]
fn a_server_out_of_reach_reads_like_one_that_does_not_exist() {
    for reach in [Reach::Namespace, Reach::Cluster(&EVERY_NAMESPACE)] {
        let unknown = read_denied("mine", "no-such-server", reach);
        assert_eq!(read_denied("mine", "hidden-server", reach), unknown);
        assert!(unknown.0.ends_with("you hold one on: k, j"), "{unknown:?}");
        assert_eq!(
            read_denied("nobody", "k", reach),
            read_denied("nobody", "no-such-server", reach)
        );
    }
}

#[test]
fn nothing_of_anybody_elses_grants_is_told() {
    let config = config();
    for group in ["mine", "nobody"] {
        for kind in [IdentityKind::Service, IdentityKind::Sso] {
            for action in [Action::ClusterRead, Action::ClusterAct, Action::Mint] {
                for server in ["k", "j", "hidden-server", "x"] {
                    let caller = caller(group, kind);
                    let (message, _) = denial(&caller, &config, action, server, Reach::Namespace);
                    assert!(!message.contains("hidden"), "{message}");
                }
            }
        }
    }
}

/// `list_servers` leaves an act grant out for a person, who cannot use it.
#[test]
fn a_person_is_not_told_of_an_act_grant_list_servers_hides() {
    let told = |kind| {
        let caller = caller("mine", kind);
        denial(
            &caller,
            &config(),
            Action::ClusterAct,
            "k",
            Reach::Namespace,
        )
        .0
    };
    assert!(told(IdentityKind::Service).ends_with("acts"));
    assert!(!told(IdentityKind::Sso).contains("acts"));
}

#[test]
fn a_long_list_is_cut_and_says_so() {
    let names: Vec<String> = (0..NAMES_MAX + 3).map(|n| format!("ns-{n}")).collect();
    let twice = names.iter().chain(&names);
    let text = listed(twice).unwrap();
    assert!(text.ends_with("ns-19 and 3 more"), "{text}");
    assert_eq!(listed(std::iter::empty()), None);
}
