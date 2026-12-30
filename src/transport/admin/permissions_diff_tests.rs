use super::super::grant_view::{Origin, grant_json};
use super::*;
use crate::config::{ConfigFile, Constraints};
use crate::exec::counting_allocator::measure;

fn diff(current: Vec<Entry>, desired: Vec<Entry>) -> JsonValue {
    serde_json::to_value(Diff::new(current, desired, Vec::new())).unwrap()
}

fn e(subject: Subject, db: &str, row_limit: Option<u32>) -> Entry {
    let constraints = Constraints {
        row_limit,
        ..Constraints::default()
    };
    entry(subject, Grant::new("s", db, Action::QueryRead, constraints))
}

#[test]
fn diff_reports_adds_removes_changes_and_unchanged() {
    let g = || Subject::Group("g".into());
    let u = || Subject::User("u".into());
    let current = vec![
        e(g(), "app", None),
        e(g(), "old", None),
        e(u(), "app", Some(5)),
    ];
    let desired = vec![
        e(g(), "app", None),
        e(g(), "new", None),
        e(u(), "app", Some(1)),
    ];
    let out = diff(current, desired);
    assert_eq!(out["unchanged"], 1);
    assert_eq!(out["add"][0]["database"], "new");
    assert_eq!(out["remove"][0]["database"], "old");
    assert_eq!(out["change"][0]["key"]["subject"]["user"], "u");
    assert_eq!(
        out["change"][0]["current"][0]["constraints"]["row_limit"],
        5
    );
    assert_eq!(
        out["change"][0]["desired"][0]["constraints"]["row_limit"],
        1
    );
}

/// An exported cluster grant posts back as it is, and only what its scope
/// reaches is compared, not the order it was written in.
#[test]
fn a_cluster_grant_round_trips_and_compares_its_scope() {
    let subject = Subject::Group("ops".into());
    let scoped = |scope: GrantScope| {
        let mut grant = Grant::new("k", "", Action::ClusterRead, Constraints::default());
        grant.scope = Some(scope);
        grant
    };
    let namespaces =
        |names: &[&str]| GrantScope::Namespaces(names.iter().map(|n| (*n).into()).collect());
    let compare = |current: &Grant, desired: &Grant| {
        let exported = grant_json(Origin::Yaml, &subject, desired, Utc::now());
        let doc: DocGrant = serde_json::from_value(exported).unwrap();
        diff(
            vec![entry(subject.clone(), current.clone())],
            vec![desired_entry(doc).unwrap()],
        )
    };
    let two = scoped(namespaces(&["a", "b"]));
    for same in [&two, &scoped(namespaces(&["b", "a"]))] {
        let out = compare(&two, same);
        assert_eq!(out["unchanged"], 1, "{out}");
    }
    let out = compare(&two, &scoped(GrantScope::ClusterWide));
    let change = &out["change"][0];
    assert_eq!(
        change["current"][0]["scope"],
        json!({ "namespaces": ["a", "b"] })
    );
    assert_eq!(change["desired"][0]["scope"], "cluster_wide", "{out}");
}

#[test]
fn desired_subject_must_be_exactly_one() {
    let doc: DocGrant = serde_json::from_value(json!({
        "subject": { "group": "g", "user": "u" },
        "server": "s", "database": "*", "action": "query_read",
    }))
    .unwrap();
    assert!(desired_entry(doc).is_err());
}

#[test]
fn a_profile_and_inline_pattern_round_trip_in_canonical_order() {
    let config = ConfigFile::from_yaml_str(r#"
servers: []
constraint_profiles:
  review: { reason_pattern: 'approved$' }
permissions:
  - group: ops
    grants:
      - { server: '*', database: '*', action: query_read, profile: review, constraints: { reason_pattern: 'TASK-[0-9]+' } }
"#).unwrap();
    let (_, subject, grant) = config.yaml_grants().next().unwrap();
    let mut exported = grant_json(Origin::Yaml, subject, grant, Utc::now());
    assert_eq!(exported["constraints"]["reason_pattern"], json!(["TASK-[0-9]+", "approved$"]));
    assert_eq!(exported["constraints"]["require_reason"], false);
    let compare = |posted| {
        let doc: DocGrant = serde_json::from_value(posted).unwrap();
        diff(vec![entry(subject.clone(), grant.clone())], vec![desired_entry(doc).unwrap()])
    };
    assert_eq!(compare(exported.clone())["unchanged"], 1);
    exported["constraints"]["reason_pattern"] = json!(["approved$", "TASK-[0-9]+", "approved$"]);
    assert_eq!(compare(exported.clone())["unchanged"], 1);
    exported["constraints"]["reason_pattern"] = json!("TASK-[0-9]+");
    assert_eq!(compare(exported)["change"][0]["desired"][0]["constraints"]["reason_pattern"], "TASK-[0-9]+");
}

/// Against the allocator, not against another calculation.
#[test]
fn a_comparison_is_charged_what_it_takes() {
    let patterns = ["^review", "TASK-[0-9]+"].into_iter()
        .map(|text| crate::config::schema::ReasonPattern::parse(text).unwrap())
        .collect::<crate::config::schema::ReasonPatterns>();
    let named = |listed: usize| (0..listed).map(|n| n.to_string()).collect::<Vec<_>>();
    for (listed, scoped) in [(0, false), (300, false), (300, true)] {
        let grant = |n: usize| {
            let mut grant = Grant::new(
                "s",
                &format!("{n:04}"),
                Action::QueryRead,
                Constraints::default(),
            );
            match scoped {
                true => grant.scope = Some(GrantScope::Namespaces(named(listed))),
                false => grant.except = named(listed),
            }
            if scoped {
                grant.constraints.reason_patterns = patterns.clone();
            }
            entry(Subject::User("u".into()), grant)
        };
        // One past a power of two: the list has just doubled.
        let mut charged = 0;
        let compare = || {
            let mut entries = Vec::new();
            (0..1025).for_each(|n| entries.push(grant(n)));
            charged = entries.iter().map(entry_bytes).sum();
            Diff::new(entries, Vec::new(), Vec::new())
        };
        let (_diff, _, most) = measure(compare);
        assert!(most <= charged, "{listed}: {most} held, {charged} charged");
    }
}
