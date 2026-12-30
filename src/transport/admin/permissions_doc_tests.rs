use futures::FutureExt;
use serde_json::json;
use uuid::Uuid;

use super::*;
use crate::exec::answer_memory::{AnswerBudget, DEFAULT_ANSWER_MEMORY_BYTES};
use crate::exec::counting_allocator::measure;
use crate::state::permissions::GrantAction;

const MIB: usize = 1024 * 1024;

fn config() -> Arc<ConfigFile> {
    Arc::new(ConfigFile::from_yaml_str("servers: []").expect("config"))
}

/// As the store answers it, with every constraint and an expiry.
fn owned_grant(db_name: Option<&str>) -> (String, LiveGrant) {
    let constraints =
        r#"{"row_limit": 100000, "require_reason": true, "statement_timeout_ms": 30000}"#;
    let grant = LiveGrant {
        id: Uuid::new_v4(),
        server: "production".into(),
        db_name: db_name.map(str::to_owned),
        action: GrantAction::QueryRead,
        constraints: serde_json::from_str(constraints).expect("json"),
        expires_at: Some(Utc::now() + chrono::Duration::days(1)),
    };
    (Uuid::new_v4().to_string(), grant)
}

/// Against the allocator, not against another calculation. `*` as a name makes
/// a grant one that evaluation cannot use.
#[test]
fn a_document_is_charged_what_its_grants_take() {
    for db_name in [None, Some("app"), Some("*")] {
        let config = config();
        let mut charged = 0;
        let read = || {
            // One past a power of two: the list has just doubled.
            let mut rows = Vec::new();
            (0..1025).for_each(|_| rows.push(owned_grant(db_name)));
            charged = rows.iter().map(owned_grant_bytes).sum();
            Effective::new(config, rows, &Checkpoint::here())
        };
        let (effective, held, most) = measure(read);
        let effective = effective.unwrap();
        assert!(
            most <= charged,
            "{db_name:?}: {most} held, {charged} charged"
        );

        let charged = effective.stored_bytes();
        let compare = || {
            let (current, unusable) = effective.into_entries().expect("not in a call");
            Diff::new(current, Vec::new(), unusable)
        };
        let (_diff, _, more) = measure(compare);
        assert!(
            held + more <= charged,
            "{db_name:?}: {held} and {more} held, {charged} charged"
        );
    }
}

/// What a call whose caller has `half` makes of `work`, and the most it held.
fn in_a_call<T>(half: usize, work: impl FnOnce() -> T) -> (T, Option<Full>, usize) {
    let budget = AnswerBudget::new(2 * half);
    let memory = budget.uncapped(&budget.share());
    let call = memory.clone().scope(async { work() });
    let (made, _, most) = measure(|| call.now_or_never().expect("waits for nothing"));
    (made, memory.refused(), most)
}

/// What spec 03 says an export and a diff may have at the default, and that it
/// is not much less than they could. Tried with a quarter of both.
#[test]
fn the_grants_a_document_may_have_are_those_of_the_spec() {
    let answer = |grants: usize, posted: &str| {
        let work = || {
            let desired = (!posted.is_empty()).then(|| {
                let body: DiffRequest = serde_json::from_str(posted)?;
                Ok::<_, serde_json::Error>(body.grants.0.expect("right"))
            });
            let desired = desired.transpose().ok()?;
            let before = Checkpoint::here();
            let rows: Vec<_> = (0..grants)
                .map(|_| owned_grant(Some("app")))
                .map(|row| AnswerMemory::charge(owned_grant_bytes(&row)).map(|()| row))
                .collect::<Result<_, _>>()
                .ok()?;
            let effective = Effective::new(config(), rows, &before).ok()?;
            let now = Utc::now();
            let Some(desired) = desired else {
                return charged(Export { effective, now }, "r").ok();
            };
            let (current, unusable) = effective.into_entries().ok()?;
            charged(Diff::new(current, desired, unusable), "r").ok()
        };
        in_a_call(DEFAULT_ANSWER_MEMORY_BYTES / 2 / 4, work)
            .0
            .is_some()
    };
    let posted = |grants: usize| {
        let grant = |_| {
            let user = Uuid::new_v4().to_string();
            json!({ "subject": { "user": user }, "server": "production", "database": "app",
                    "action": "query_read" })
        };
        json!({ "grants": (0..grants).map(grant).collect::<Vec<_>>() }).to_string()
    };
    assert!(answer(29_000 / 4, ""));
    assert!(!answer(32_000 / 4, ""));
    assert!(answer(19_000 / 4, &posted(19_000 / 4)));
    assert!(!answer(21_000 / 4, &posted(21_000 / 4)));
}

/// A body of 16 MiB has room for four million names, and takes many times that
/// once read, in whichever list of a grant they are; or for one very long name.
#[test]
fn a_posted_document_is_not_read_past_what_there_is_memory_for() {
    let grant = |field: &str, value: JsonValue| {
        let mut grant = json!({ "subject": { "user": "u" }, "server": "s", "database": "d",
                                "action": "query_read" });
        grant[field] = value;
        grant
    };
    let names: Vec<_> = (0..100_000).map(|n| n.to_string()).collect();
    let long = "x".repeat(4 * MIB);
    for grants in [
        vec![grant("database", json!("d")); 10_000],
        vec![grant("except", json!(names))],
        vec![grant("scope", json!({ "namespaces": names }))],
        vec![grant("except", json!([long]))],
        vec![grant("server", json!(long))],
        vec![grant("subject", json!({ "group": long }))],
    ] {
        let body = json!({ "grants": grants }).to_string();
        let parse = || serde_json::from_str::<DiffRequest>(&body);
        let (read, refused, most) = in_a_call(2 * MIB, || parse().is_ok());
        assert_eq!((read, refused), (false, Some(Full::Caller)));
        assert!(most <= 2 * MIB, "{most} of {}", body.len());

        // Where there is room it is charged what it takes: nothing is cloned.
        // But for a list of one, which has four places.
        let (read, _, most) = in_a_call(64 * MIB, || parse().expect("room"));
        let entries = read.grants.0.expect("right");
        let charged: usize = entries.iter().map(entry_bytes).sum();
        assert!(most <= charged + 1024, "{most} held, {charged} charged");
    }
}

#[test]
fn patterned_documents_charge_compiled_and_posted_patterns() {
    let make = || {
        let before = Checkpoint::here();
        let rows = (0..64).map(|_| {
            let mut row = owned_grant(Some("app"));
            row.1.constraints["reason_pattern"] = json!("TASK-[0-9]+");
            AnswerMemory::charge(owned_grant_bytes(&row))?;
            Ok(row)
        }).collect::<Result<_, Full>>()?;
        Effective::new(config(), rows, &before)
    };
    let (loaded, refused, _) = in_a_call(MIB, make);
    assert!(matches!(loaded, Err(Full::Caller)));
    assert_eq!(refused, Some(Full::Caller));
    let (loaded, _, most) = in_a_call(16 * MIB, make);
    assert!(most <= loaded.unwrap().stored_bytes());

    let reason_pattern: Vec<_> = (0..2000).map(|n| format!("TASK-{n:04}-{}", "x".repeat(90))).collect();
    let body = json!({ "grants": [{ "subject": { "user": "u" }, "server": "s", "database": "d",
        "action": "query_read", "constraints": { "reason_pattern": reason_pattern } }] }).to_string();
    let parse = || serde_json::from_str::<DiffRequest>(&body);
    let (read, refused, _) = in_a_call(64 * 1024, parse);
    assert!(read.is_err());
    assert_eq!(refused, Some(Full::Caller));
    let (read, held, _) = measure(|| parse().unwrap());
    let entries = read.grants.0.unwrap();
    assert!(held <= entry_bytes(&entries[0]));
}

/// A namespace counts once, however often it is posted, and where there is no
/// room for a second one.
#[test]
fn a_repeated_namespace_is_charged_once() {
    let long = "x".repeat(3 * MIB / 2);
    let names = [vec!["web"; 100_000], vec![long.as_str(); 3]].concat();
    let body = json!({ "grants": [{
        "subject": { "user": "u" }, "server": "s", "database": "", "action": "cluster_read",
        "scope": { "namespaces": names },
    }] });
    let body = body.to_string();
    let read = || serde_json::from_str::<DiffRequest>(&body).expect("room for one");
    let (read, refused, most) = in_a_call(2 * MIB, read);
    assert_eq!(refused, None);
    assert!(most <= 2 * MIB, "a second one was copied: {most}");
    let entries = read.grants.0.expect("right");
    assert!(entry_bytes(&entries[0]) < long.len() + 2 * 1024);
}

/// What an export says beside its grants is not copied to be thrown away.
#[test]
fn a_long_text_nobody_reads_takes_no_memory() {
    for unread in ["source", "profile"] {
        let mut grant = json!({ "subject": { "user": "u" }, "server": "s", "database": "d",
                                "action": "query_read" });
        grant[unread] = json!("x".repeat(4 * MIB));
        let body = json!({ "grants": [grant] }).to_string();
        let read = || serde_json::from_str::<DiffRequest>(&body).is_ok();
        let (read, refused, most) = in_a_call(2 * MIB, read);
        assert_eq!((read, refused), (true, None), "{unread}");
        assert!(most < MIB, "{unread}: {most}");
    }
}

/// The first wrong grant is told, also when those after it would not fit.
#[test]
fn a_wrong_subject_is_told_whatever_follows() {
    let grant = |subject: JsonValue| json!({ "subject": subject, "server": "s", "database": "d", "action": "query_read" });
    let mut grants = vec![grant(json!({ "user": "u" })); 10_000];
    grants[1] = grant(json!({ "user": "u", "group": "g" }));
    let body = json!({ "grants": grants }).to_string();
    let read = || serde_json::from_str::<DiffRequest>(&body).expect("read to its end");
    let (read, refused, _) = in_a_call(2 * MIB, read);
    assert_eq!(refused, None);
    let wrong = read.grants.0.expect_err("two subjects");
    assert!(wrong.starts_with("grants[1]: subject must name"), "{wrong}");
}
