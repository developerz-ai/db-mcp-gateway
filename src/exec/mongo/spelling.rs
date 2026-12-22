//! Near misses for a name the server or the gateway does not know: the
//! existing names closest to the one typed, so an agent's next call can be
//! the fix instead of the same mistake.

/// Names offered at most.
const MAX_NEAR_MISSES: usize = 5;

/// Stages, query operators, accumulators and expressions in common use.
/// Only offered as spellings: the server stays the judge of what exists.
const OPERATORS: &[&str] = &[
    // stages
    "$addFields",
    "$bucket",
    "$bucketAuto",
    "$collStats",
    "$count",
    "$densify",
    "$documents",
    "$facet",
    "$fill",
    "$geoNear",
    "$graphLookup",
    "$group",
    "$indexStats",
    "$limit",
    "$lookup",
    "$match",
    "$project",
    "$redact",
    "$replaceRoot",
    "$replaceWith",
    "$sample",
    "$set",
    "$setWindowFields",
    "$skip",
    "$sort",
    "$sortByCount",
    "$unionWith",
    "$unset",
    "$unwind",
    // query operators
    "$all",
    "$and",
    "$elemMatch",
    "$eq",
    "$exists",
    "$expr",
    "$gt",
    "$gte",
    "$in",
    "$jsonSchema",
    "$lt",
    "$lte",
    "$mod",
    "$ne",
    "$nin",
    "$nor",
    "$not",
    "$options",
    "$or",
    "$regex",
    "$search",
    "$size",
    "$text",
    "$type",
    // accumulators and expressions
    "$abs",
    "$add",
    "$addToSet",
    "$arrayElemAt",
    "$arrayToObject",
    "$avg",
    "$ceil",
    "$concat",
    "$concatArrays",
    "$cond",
    "$convert",
    "$dateAdd",
    "$dateDiff",
    "$dateFromString",
    "$dateSubtract",
    "$dateToParts",
    "$dateToString",
    "$dateTrunc",
    "$dayOfMonth",
    "$dayOfWeek",
    "$divide",
    "$filter",
    "$first",
    "$floor",
    "$getField",
    "$hour",
    "$ifNull",
    "$indexOfArray",
    "$indexOfBytes",
    "$isArray",
    "$isNumber",
    "$last",
    "$let",
    "$literal",
    "$map",
    "$max",
    "$mergeObjects",
    "$min",
    "$minute",
    "$month",
    "$multiply",
    "$objectToArray",
    "$percentile",
    "$pow",
    "$push",
    "$range",
    "$reduce",
    "$regexFind",
    "$regexFindAll",
    "$regexMatch",
    "$replaceAll",
    "$replaceOne",
    "$reverseArray",
    "$round",
    "$second",
    "$setUnion",
    "$slice",
    "$sortArray",
    "$split",
    "$stdDevPop",
    "$strLenCP",
    "$substr",
    "$substrCP",
    "$subtract",
    "$sum",
    "$switch",
    "$toBool",
    "$toDate",
    "$toDouble",
    "$toInt",
    "$toLong",
    "$toLower",
    "$toObjectId",
    "$toString",
    "$toUpper",
    "$trim",
    "$week",
    "$year",
    "$zip",
];

/// The operators spelled closest to `typed`.
pub(super) fn near_operators(typed: &str) -> Vec<String> {
    closest(typed, OPERATORS.iter().copied())
}

/// Up to [`MAX_NEAR_MISSES`] of `names` within a third of `typed`'s length in
/// edits, case-insensitively, closest first.
pub(super) fn closest<'n>(typed: &str, names: impl Iterator<Item = &'n str>) -> Vec<String> {
    let typed: Vec<char> = typed.to_lowercase().chars().collect();
    let limit = (typed.len() / 3).max(2);
    let mut scored: Vec<(usize, &str)> = names
        .filter_map(|name| {
            let lowered: Vec<char> = name.to_lowercase().chars().collect();
            if lowered.len().abs_diff(typed.len()) > limit {
                return None;
            }
            let distance = edit_distance(&typed, &lowered);
            (distance <= limit).then_some((distance, name))
        })
        .collect();
    scored.sort_unstable();
    scored
        .into_iter()
        .take(MAX_NEAR_MISSES)
        .map(|(_, name)| name.to_owned())
        .collect()
}

/// Insertions, deletions, substitutions and adjacent transpositions
/// (`$macth` → `$match` is one edit).
fn edit_distance(a: &[char], b: &[char]) -> usize {
    let mut before: Vec<usize> = Vec::new();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut current = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            current[j] = (previous[j] + 1)
                .min(current[j - 1] + 1)
                .min(previous[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                current[j] = current[j].min(before[j - 2] + 1);
            }
        }
        before = std::mem::replace(&mut previous, current);
    }
    previous[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_misspelled_operator_finds_its_own() {
        for (typed, meant) in [
            ("$macth", "$match"),
            ("$lookUp", "$lookup"),
            ("$summ", "$sum"),
            ("$eqq", "$eq"),
            ("$dateToStr", "$dateToString"),
        ] {
            let near = near_operators(typed);
            assert!(near.iter().any(|n| n == meant), "{typed}: {near:?}");
            assert!(near.len() <= MAX_NEAR_MISSES);
        }
        assert!(near_operators("$quantumEntangle").is_empty());
    }

    #[test]
    fn names_come_closest_first_and_never_the_distant_ones() {
        let names = ["orders", "users", "user_events", "usr"];
        assert_eq!(closest("usres", names.into_iter()), ["users", "usr"]);
        assert_eq!(closest("Users", names.into_iter())[0], "users");
        assert!(closest("invoices", names.into_iter()).is_empty());
    }

    #[test]
    fn distances() {
        let distance = |a: &str, b: &str| {
            let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
            edit_distance(&a, &b)
        };
        assert_eq!(distance("usres", "users"), 1);
        assert_eq!(distance("", "abc"), 3);
        assert_eq!(distance("abc", ""), 3);
        assert_eq!(distance("kitten", "sitting"), 3);
    }
}
