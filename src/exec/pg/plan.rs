//! Reads the plan `EXPLAIN (FORMAT JSON)` answers: the few numbers the
//! `explain` tool puts beside it, so an agent need not walk the tree, and the
//! tables a plan spends its work on, for a read that ran out of its time.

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
    let nodes = nodes(root);
    let mut seq_scans: Vec<String> = Vec::new();
    for Node { json, .. } in &nodes {
        if is_whole_scan(json)
            && let Some(relation) = text(json, "Relation Name")
            && !seq_scans.iter().any(|seen| seen == relation)
        {
            seq_scans.push(relation.to_owned());
        }
    }
    Some(PlanSummary {
        total_cost: number(root, TOTAL_COST)?,
        plan_rows: number(root, PLAN_ROWS)?,
        seq_scans,
        node_count: nodes.len() as u64,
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

/// The relations `plan` reads, the costliest first. It has to be a `VERBOSE`
/// one, which alone gives their schemas.
pub(super) fn scans(plan: &Value) -> Vec<Scan> {
    let Some(root) = root(plan) else {
        return Vec::new();
    };
    let whole_cost = cost(root).max(f64::MIN_POSITIVE);
    let mut scans: Vec<Scan> = Vec::new();
    for Node { json, runs } in nodes(root) {
        let named = (text(json, "Schema"), text(json, "Relation Name"));
        let (Some(schema), Some(relation)) = named else {
            continue;
        };
        if is_cut_short(json, runs, whole_cost) {
            continue;
        }
        let repeated: f64 = children(json)
            .filter(|child| is_sub_plan(child))
            .map(|child| cost(child) * runs_under(json, child))
            .sum();
        let scan = Scan {
            schema: schema.to_owned(),
            relation: relation.to_owned(),
            share: ((cost(json) - repeated).max(0.0) * runs / whole_cost).min(1.0),
            whole: is_whole_scan(json),
            runs,
            rows: number(json, PLAN_ROWS).unwrap_or(0.0) * runs,
        };
        match scans
            .iter_mut()
            .find(|seen| seen.schema == scan.schema && seen.relation == scan.relation)
        {
            Some(seen) => {
                seen.share = (seen.share + scan.share).min(1.0);
                seen.whole |= scan.whole;
                seen.runs = seen.runs.max(scan.runs);
                seen.rows += scan.rows;
            }
            None => scans.push(scan),
        }
    }
    scans.sort_by(|a, b| b.share.total_cmp(&a.share));
    scans
}

const TOTAL_COST: &str = "Total Cost";
const PLAN_ROWS: &str = "Plan Rows";

#[derive(Debug, Clone, Copy)]
struct Node<'p> {
    json: &'p Value,
    /// How often the plan runs it; `Total Cost` is that of one.
    runs: f64,
}

fn root(plan: &Value) -> Option<&Value> {
    plan.get(0)?.get("Plan")
}

/// `root` and every node below it, in plan order.
fn nodes(root: &Value) -> Vec<Node<'_>> {
    let mut nodes = Vec::new();
    let mut pending = vec![Node {
        json: root,
        runs: 1.0,
    }];
    while let Some(node) = pending.pop() {
        nodes.push(node);
        // What it keeps is read once, however often it is asked.
        let runs = match text(node.json, "Node Type") {
            Some("Materialize") => 1.0,
            _ => node.runs,
        };
        let below = children(node.json).map(|child| Node {
            json: child,
            runs: runs * runs_under(node.json, child),
        });
        // Reversed onto the stack, so nodes are visited in plan order.
        let below: Vec<Node<'_>> = below.collect();
        pending.extend(below.into_iter().rev());
    }
    nodes
}

fn children(node: &Value) -> impl Iterator<Item = &Value> {
    let plans = node.get("Plans").and_then(Value::as_array);
    plans.into_iter().flatten()
}

/// How often `node` runs its `child` each time it runs. Plain `EXPLAIN` does
/// not say, but the cost of a node counts every run of those below it.
fn runs_under(node: &Value, child: &Value) -> f64 {
    let repeated = |child: &Value| is_looked_up(node, child) || is_run_per_row(node, child);
    if !repeated(child) {
        return 1.0;
    }
    let (often, once): (Vec<&Value>, Vec<&Value>) =
        children(node).partition(|child| repeated(child));
    let sum = |nodes: &[&Value]| nodes.iter().map(|node| cost(node)).sum::<f64>();
    let runs = ((cost(node) - sum(&once)) / sum(&often).max(f64::MIN_POSITIVE)).max(1.0);
    if is_looked_up(node, child) {
        // The join's own work is in its cost too.
        let outer = once.iter().filter_map(|outer| number(outer, PLAN_ROWS));
        runs.min(outer.fold(1.0, f64::max))
    } else {
        runs
    }
}

/// The inner side of a nested loop.
fn is_looked_up(node: &Value, child: &Value) -> bool {
    text(node, "Node Type") == Some("Nested Loop")
        && text(child, "Parent Relationship") == Some("Inner")
}

fn is_sub_plan(child: &Value) -> bool {
    text(child, "Parent Relationship") == Some("SubPlan")
}

/// A correlated subquery. One that is not is hashed: the expression of `node`
/// that uses it says so.
fn is_run_per_row(node: &Value, child: &Value) -> bool {
    let hashed = format!("hashed {}", text(child, "Subplan Name").unwrap_or_default());
    let says =
        |(key, value): (&String, &Value)| key != "Plans" && value.to_string().contains(&hashed);
    let fields = node.as_object();
    is_sub_plan(child) && !fields.is_some_and(|fields| fields.iter().any(says))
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
