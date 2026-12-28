use std::time::{Duration, Instant};

use serde_json::json;

use super::*;

#[test]
fn a_join_tree_is_counted_and_its_seq_scans_named_once() {
    let plan = json!([{"Plan": {
        "Node Type": "Hash Join", "Total Cost": 42.5, "Plan Rows": 10,
        "Plans": [
            {"Node Type": "Seq Scan", "Relation Name": "orders",
             "Total Cost": 20.0, "Plan Rows": 100},
            {"Node Type": "Hash", "Plans": [
                {"Node Type": "Seq Scan", "Relation Name": "users"},
                {"Node Type": "Seq Scan", "Relation Name": "orders"}
            ]}
        ]
    }}]);
    assert_eq!(
        summarize(&plan),
        Some(PlanSummary {
            total_cost: 42.5,
            plan_rows: 10.0,
            seq_scans: vec!["orders".into(), "users".into()],
            node_count: 5,
        })
    );
}

#[test]
fn an_index_scan_is_no_seq_scan() {
    let plan = json!([{"Plan": {
        "Node Type": "Index Scan", "Relation Name": "users",
        "Total Cost": 8.17, "Plan Rows": 1
    }}]);
    let summary = summarize(&plan).expect("summary");
    assert!(summary.seq_scans.is_empty());
    assert_eq!(summary.node_count, 1);
}

#[test]
fn a_plan_without_a_root_has_no_summary() {
    assert_eq!(summarize(&json!([])), None);
    assert_eq!(summarize(&json!({"Plan": {}})), None);
    assert_eq!(summarize(&json!([{"Plan": {"Node Type": "Result"}}])), None);
    assert!(scans("[]").is_empty());
}

/// A node of `kind`, on `relation` when that is not empty.
fn node(kind: &str, relation: &str, cost: f64, rows: f64, plans: Vec<Value>) -> Value {
    let mut node = json!({
        "Node Type": kind, "Total Cost": cost, "Plan Rows": rows, "Plans": plans,
        "Parent Relationship": "Outer",
    });
    if !relation.is_empty() {
        node["Schema"] = json!("app");
        node["Relation Name"] = json!(relation);
    }
    node
}

fn standing(mut node: Value, as_what: &str) -> Value {
    node["Parent Relationship"] = json!(as_what);
    node["Subplan Name"] = json!("SubPlan 1");
    node
}

fn scans_under(root: Value) -> Vec<Scan> {
    scans(&json!([{ "Plan": root }]).to_string())
}

/// `relation runs share`, the costliest first, of the plan under `root`.
fn costliest(root: Value) -> Vec<String> {
    scans_under(root)
        .iter()
        .map(|scan| format!("{} {:.0} {:.2}", scan.relation, scan.runs, scan.share))
        .collect()
}

/// The numbers are those of Postgres 18 for `SELECT s.id, (SELECT count(*)
/// FROM ev WHERE ev.note = s.x::text) FROM small s`: the outer scan's cost is
/// all but that of what runs for each of its rows.
#[test]
fn a_correlated_subquery_counts_for_every_row() {
    let scan = node("Seq Scan", "ev", 5871.0, 1.0, vec![]);
    let count = standing(node("Aggregate", "", 5871.01, 1.0, vec![scan]), "SubPlan");
    let mut outer = node("Seq Scan", "small", 2_935_514.25, 500.0, vec![count]);
    assert_eq!(costliest(outer.clone()), ["ev 500 1.00", "small 1 0.00"]);
    // One that is hashed is run once, whatever else the scan costs.
    outer["Filter"] = json!("(NOT (ANY (s.x = (hashed SubPlan 1).col1)))");
    assert_eq!(costliest(outer.clone()), ["small 1 1.00", "ev 1 0.00"]);
    // Another one is, whose name starts like its own.
    outer["Filter"] = json!("(NOT (hashed SubPlan 12))");
    assert_eq!(costliest(outer), ["ev 500 1.00", "small 1 0.00"]);
}

#[test]
fn the_inner_side_of_a_loop_counts_for_every_row_of_the_outer() {
    let looped = |inner: Value, cost: f64| {
        let outer = node("Seq Scan", "orders", 200.0, 10_000.0, vec![]);
        node(
            "Nested Loop",
            "",
            cost,
            10_000.0,
            vec![outer, standing(inner, "Inner")],
        )
    };
    let lookup = node("Index Scan", "items", 8.0, 3.0, vec![]);
    let plan = looped(lookup, 80_400.0);
    assert_eq!(
        costliest(plan.clone()),
        ["items 10000 1.00", "orders 1 0.00"]
    );
    let items = &scans_under(plan)[0];
    assert!(!items.whole && items.rows == 30_000.0, "{items:?}");
    // What is kept is read once, and the join itself is the work.
    let scan = node("Seq Scan", "items", 4_000.0, 200_000.0, vec![]);
    let kept = node("Materialize", "", 5_000.0, 200_000.0, vec![scan]);
    assert_eq!(
        costliest(looped(kept, 9e7)),
        ["items 1 0.00", "orders 1 0.00"]
    );
}

/// What a relation is read for twice is one relation's work.
#[test]
fn scans_of_one_relation_are_added_up() {
    let scans = vec![
        node("Seq Scan", "events", 60.0, 10.0, vec![]),
        node("Bitmap Heap Scan", "events", 20.0, 10.0, vec![]),
        node("Seq Scan", "users", 20.0, 10.0, vec![]),
    ];
    let append = node("Append", "", 100.0, 30.0, scans);
    assert_eq!(costliest(append), ["events 1 0.80", "users 1 0.20"]);
}

/// The first rows of a table are had at once, but a filter can find none.
#[test]
fn a_scan_that_a_limit_cuts_short_is_not_named() {
    let limited = |scan: Value| costliest(node("Limit", "", 6.0, 1.0, vec![scan]));
    let mut scan = node("Seq Scan", "events", 60.0, 10.0, vec![]);
    assert!(limited(scan.clone()).is_empty());
    scan["Filter"] = json!("(events.note = 'x'::text)");
    assert_eq!(limited(scan), ["events 1 1.00"]);
}

/// Both walk the plan on a worker thread, where no timeout stops them. The
/// bound is no measure of either, which take milliseconds: a walk that looks
/// at all of a node's children for each of them takes minutes here.
#[test]
fn a_thousand_subqueries_in_one_filter_are_read_in_one_pass() {
    let filter: Vec<String> = (1..=1_000)
        .map(|at| format!("((SubPlan {at}) = {at})"))
        .collect();
    let subplans = (1..=1_000).map(|at| {
        let scan = node("Index Scan", "items", 8.0, 1.0, vec![]);
        let mut subplan = standing(scan, "SubPlan");
        subplan["Subplan Name"] = json!(format!("SubPlan {at}"));
        subplan
    });
    let mut root = node("Seq Scan", "orders", 80_000.0, 10.0, subplans.collect());
    root["Filter"] = json!(filter.join(" OR "));
    let started = Instant::now();
    let summary = summarize(&json!([{ "Plan": &root }])).expect("a root");
    assert_eq!((summary.node_count, summary.seq_scans.len()), (1_001, 1));
    assert_eq!(costliest(root), ["items 10 1.00", "orders 1 0.00"]);
    assert!(started.elapsed() < Duration::from_secs(10));
}

/// Nor is time lost on relations that are many, and each another.
#[test]
fn ten_thousand_partitions_are_read_in_one_pass() {
    let name = |at: usize| format!("events_{at:05}");
    let parts = (0..10_000).map(|at| node("Seq Scan", &name(at), 1.0, 1.0, vec![]));
    let root = node("Append", "", 10_000.0, 10_000.0, parts.collect());
    let summary = summarize(&json!([{ "Plan": &root }])).expect("a root");
    assert_eq!(summary.seq_scans.len(), 10_000);
    assert_eq!(summary.seq_scans[9_999], name(9_999));
    assert_eq!(scans_under(root).len(), 10_000);
}

#[test]
fn a_plan_too_large_to_read_says_nothing() {
    let mut scan = node("Seq Scan", "events", 60.0, 10.0, vec![]);
    assert_eq!(scans_under(scan.clone()).len(), 1);
    scan["Filter"] = json!("x".repeat(MAX_PLAN_BYTES));
    assert!(scans_under(scan).is_empty());
}
