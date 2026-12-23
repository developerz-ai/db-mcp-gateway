//! Operators and stages no command may carry, at any depth.
//!
//! The walk is over the whole tree because the deny-shaped operators can
//! appear in pipelines, projections, filters, sub-pipelines (`$lookup`'s
//! pipeline), `$facet` branches, or as the *value* of a key.

use serde_json::Value;

use super::RejectReason;

/// Each of these can drive a write or arbitrary JS execution:
///
/// - `$out` — writes the pipeline output to a collection.
/// - `$merge` — same, but with upsert semantics (mongo's `$out` successor).
/// - `$function` — server-side JS evaluation (any side effect).
/// - `$where` — JS predicate evaluation. Static analysis of arbitrary JS
///   for purity is impossible, so the conservative choice is reject all.
/// - `$accumulator` — custom aggregation accumulator running server-side
///   JS (`init`/`accumulate`/`merge`/`finalize`), reachable inside an
///   allowed `aggregate` pipeline (e.g. nested in `$group`).
const DENIED_OPERATORS: &[&str] = &["$out", "$merge", "$function", "$where", "$accumulator"];

/// Prefix of the operators the server keeps for itself but parses from any
/// client. `$_internalJsEmit` and `$_internalJsReduce` run server-side JS
/// under nothing more than `find`, so the prefix is refused whole: naming
/// them one by one would miss the next release's.
const INTERNAL_PREFIX: &str = "$_";

const OTHER_SESSIONS: &str =
    "it reads other sessions' operations and queries, not this database's documents";
const OTHER_DATABASES: &str =
    "it reads the server's catalog of every database, not this database's documents";
const NEVER_ENDS: &str = "it never ends, and nothing here stands in for it: a `find` with a `sort` \
     and a `filter` on `_id` finds documents added since, if their `_id` only grows, never updates \
     or deletes";

/// Stages that answer with server state rather than a collection's
/// documents — the aggregation counterpart of the `system.*` collections —
/// or that have no end.
const REFUSED_STAGES: &[(&str, &str)] = &[
    ("$currentOp", OTHER_SESSIONS),
    ("$listLocalSessions", OTHER_SESSIONS),
    ("$listSampledQueries", OTHER_SESSIONS),
    ("$listSessions", OTHER_SESSIONS),
    ("$operationMetrics", OTHER_SESSIONS),
    ("$planCacheStats", OTHER_SESSIONS),
    ("$querySettings", OTHER_SESSIONS),
    ("$queryStats", OTHER_SESSIONS),
    ("$listCatalog", OTHER_DATABASES),
    ("$listClusterCatalog", OTHER_DATABASES),
    ("$shardedDataDistribution", OTHER_DATABASES),
    ("$changeStream", NEVER_ENDS),
];

/// The first refused operator or stage under `value`, whatever its depth.
pub(super) fn check_operators(value: &Value) -> Result<(), RejectReason> {
    match value {
        Value::Object(map) => map.iter().try_for_each(|(key, child)| {
            check_key(key)?;
            check_operators(child)
        }),
        Value::Array(items) => items.iter().try_for_each(check_operators),
        _ => Ok(()),
    }
}

fn check_key(key: &str) -> Result<(), RejectReason> {
    if !key.starts_with('$') {
        return Ok(());
    }
    if let Some(denied) = DENIED_OPERATORS.iter().find(|denied| **denied == key) {
        return Err(RejectReason::DisallowedOperator(denied));
    }
    if key.starts_with(INTERNAL_PREFIX) {
        return Err(RejectReason::InternalOperator);
    }
    match REFUSED_STAGES.iter().find(|(stage, _)| *stage == key) {
        Some((stage, why)) => Err(RejectReason::RefusedStage { stage, why }),
        None => Ok(()),
    }
}
