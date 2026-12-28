//! Reads the plan `EXPLAIN (FORMAT JSON)` answers: the few numbers the
//! `explain` tool puts beside it, so an agent need not walk the tree, and the
//! tables a plan spends its work on, for a read that ran out of its time.
//!
//! The caller decides how large a plan is, and no timeout stops a walk of it:
//! each reads every node once, and works out once what all below it share.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize, PartialEq)]
pub(crate) struct PlanSummary {
    /// The root node's `Total Cost`, in the planner's units.
    total_cost: f64,
    /// The root node's `Plan Rows`, the planner's row estimate.
    plan_rows: f64,
    /// `Relation Name` of every `Seq Scan` node, first occurrence order,
    /// each once.
    seq_scans: Vec<String>,
    /// Plan nodes, the root and every node under `Plans` (sub-plans and
    /// init-plans included).
    node_count: u64,
}

/// The summary of `plan`, the `[{"Plan": {…}}]` Postgres returns; `None`
/// when it has no such root (the plan itself is still the answer).
pub(crate) fn summarize(plan: &Value) -> Option<PlanSummary> {
    let root = root(plan)?;
    let mut seq_scans = Vec::new();
    let mut named = HashSet::new();
    let mut node_count = 0;
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        node_count += 1;
        if is_whole_scan(node)
            && let Some(relation) = text(node, "Relation Name")
            && named.insert(relation)
        {
            seq_scans.push(relation.to_owned());
        }
        // Reversed onto the stack, so nodes are visited in plan order.
        pending.extend(children(node).iter().rev());
    }
    Some(PlanSummary {
        total_cost: number(root, TOTAL_COST)?,
        plan_rows: number(root, PLAN_ROWS)?,
        seq_scans,
        node_count,
    })
}

/// One relation a plan reads, all of its scans together.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Scan {
    pub(super) schema: String,
    pub(super) relation: String,
    /// Its part of the plan's cost, from 0 to 1.
    pub(super) share: f64,
    /// Whether it is read from end to end.
    pub(super) whole: bool,
    /// How often: once for each row it is looked up for.
    pub(super) runs: f64,
    /// The rows the planner expects of it, over all of that.
    pub(super) rows: f64,
}

/// A larger one is not read: that takes tens of milliseconds, in which the
/// worker it is done on serves nobody, and all there is to gain is a hint.
const MAX_PLAN_BYTES: usize = 2 * 1024 * 1024;

/// The relations read by `plan`, as the server wrote it, the costliest first;
/// none when it cannot be read. It has to be a `VERBOSE` one, which alone gives
/// their schemas.
pub(super) fn scans(plan: &str) -> Vec<Scan> {
    if plan.len() > MAX_PLAN_BYTES {
        return Vec::new();
    }
    let plan: Option<Value> = serde_json::from_str(plan).ok();
    let Some(root) = plan.as_ref().and_then(root) else {
        return Vec::new();
    };
    let whole_cost = cost(root).max(f64::MIN_POSITIVE);
    let mut scans: Vec<Scan> = Vec::new();
    let mut places = HashMap::new();
    // Each node, and how often the plan runs it: `Total Cost` is that of one.
    let mut pending = vec![(root, 1.0)];
    while let Some((node, runs)) = pending.pop() {
        let below = below(node);
        if let Some(scan) = scan(node, runs, &below, whole_cost) {
            match places.entry((text(node, "Schema"), text(node, "Relation Name"))) {
                Entry::Vacant(place) => {
                    place.insert(scans.len());
                    scans.push(scan);
                }
                Entry::Occupied(place) => scans[*place.get()].add(&scan),
            }
        }
        // What it keeps is read once, however often it is asked.
        let runs = match text(node, "Node Type") {
            Some("Materialize") => 1.0,
            _ => runs,
        };
        let below = below.into_iter().rev();
        pending.extend(below.map(|(child, often)| (child, runs * often)));
    }
    scans.sort_by(|a, b| b.share.total_cmp(&a.share));
    scans
}

impl Scan {
    fn add(&mut self, other: &Self) {
        self.share = (self.share + other.share).min(1.0);
        self.whole |= other.whole;
        self.runs = self.runs.max(other.runs);
        self.rows += other.rows;
    }
}

/// What `node`, which the plan runs `runs` times, reads of a relation itself.
fn scan(node: &Value, runs: f64, below: &[(&Value, f64)], whole_cost: f64) -> Option<Scan> {
    let (schema, relation) = (text(node, "Schema")?, text(node, "Relation Name")?);
    if is_cut_short(node, runs, whole_cost) {
        return None;
    }
    let sub_plans = below.iter().filter(|(child, _)| is_sub_plan(child));
    let repeated: f64 = sub_plans.map(|(child, often)| cost(child) * often).sum();
    Some(Scan {
        schema: schema.to_owned(),
        relation: relation.to_owned(),
        share: ((cost(node) - repeated).max(0.0) * runs / whole_cost).min(1.0),
        whole: is_whole_scan(node),
        runs,
        rows: number(node, PLAN_ROWS).unwrap_or(0.0) * runs,
    })
}

const TOTAL_COST: &str = "Total Cost";
const PLAN_ROWS: &str = "Plan Rows";

fn root(plan: &Value) -> Option<&Value> {
    plan.get(0)?.get("Plan")
}

fn children(node: &Value) -> &[Value] {
    let plans = node.get("Plans").and_then(Value::as_array);
    plans.map_or(&[], Vec::as_slice)
}

/// How often a node runs one below it.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Often {
    Once,
    /// The inner side of a nested loop: for each row of the outer one.
    PerOuterRow,
    /// A correlated subquery.
    PerRow,
}

/// The children of `node`, each with how often it runs that one each time it
/// runs. Plain `EXPLAIN` does not say, but the cost of a node counts every run
/// of those below it.
fn below(node: &Value) -> Vec<(&Value, f64)> {
    let hashed = hashed(node);
    let is_loop = text(node, "Node Type") == Some("Nested Loop");
    let often = |child: &Value| match text(child, "Parent Relationship") {
        Some("Inner") if is_loop => Often::PerOuterRow,
        Some("SubPlan") if !sub_plan(child).is_some_and(|name| hashed.contains(name)) => {
            Often::PerRow
        }
        _ => Often::Once,
    };
    let below: Vec<(&Value, Often)> = children(node).iter().map(|it| (it, often(it))).collect();
    let (mut once, mut repeated, mut outer_rows) = (0.0, 0.0, 1.0_f64);
    for (child, often) in &below {
        if *often == Often::Once {
            once += cost(child);
            outer_rows = outer_rows.max(number(child, PLAN_ROWS).unwrap_or(1.0));
        } else {
            repeated += cost(child);
        }
    }
    let per_row = ((cost(node) - once) / repeated.max(f64::MIN_POSITIVE)).max(1.0);
    let runs = |often| match often {
        Often::Once => 1.0,
        // The join's own work is in its cost too.
        Often::PerOuterRow => per_row.min(outer_rows),
        Often::PerRow => per_row,
    };
    let below = below.into_iter();
    below.map(|(child, often)| (child, runs(often))).collect()
}

/// The subqueries `node` runs once and keeps, which its expressions say of
/// them: `(hashed SubPlan 1)`. By what follows `SubPlan` in their names.
fn hashed(node: &Value) -> HashSet<&str> {
    let mut hashed = HashSet::new();
    let fields = node.as_object().into_iter().flatten();
    let own = fields.filter(|(field, _)| *field != "Plans");
    let mut pending: Vec<&Value> = own.map(|(_, value)| value).collect();
    while let Some(value) = pending.pop() {
        match value {
            Value::String(text) => {
                let named = text.split("hashed SubPlan ").skip(1);
                hashed.extend(named.filter_map(|rest| {
                    rest.split(|c: char| !c.is_alphanumeric() && c != '_')
                        .next()
                }));
            }
            Value::Array(values) => pending.extend(values),
            Value::Object(fields) => pending.extend(fields.values()),
            _ => {}
        }
    }
    hashed
}

fn sub_plan(child: &Value) -> Option<&str> {
    text(child, "Subplan Name")?.strip_prefix("SubPlan ")
}

fn is_sub_plan(child: &Value) -> bool {
    text(child, "Parent Relationship") == Some("SubPlan")
}

/// Whether a `LIMIT` stops the scan long before its end: the plan costs less
/// than half of it. One with a filter is not taken for that, for the planner
/// counts on rows that pass it, and where none does the table is read whole.
fn is_cut_short(scan: &Value, runs: f64, whole_cost: f64) -> bool {
    is_whole_scan(scan) && scan.get("Filter").is_none() && cost(scan) * runs > 2.0 * whole_cost
}

fn is_whole_scan(node: &Value) -> bool {
    text(node, "Node Type") == Some("Seq Scan")
}

fn cost(node: &Value) -> f64 {
    number(node, TOTAL_COST).unwrap_or(0.0)
}

fn number(node: &Value, field: &str) -> Option<f64> {
    node.get(field)?.as_f64()
}

fn text<'p>(node: &'p Value, field: &str) -> Option<&'p str> {
    node.get(field)?.as_str()
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
