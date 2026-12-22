//! Near misses for a name the server or the gateway does not know: the
//! existing names closest to the one typed, so an agent's next call can be
//! the fix instead of the same mistake.

/// Names offered at most.
const MAX_NEAR_MISSES: usize = 5;

/// Pairs of characters compared for one name typed, all names together: more
/// than a thousand names of twenty characters, in a few milliseconds. The
/// scoring never yields, so no timeout could end it: its work is what is
/// bounded.
const MAX_CELLS: usize = 500_000;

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
/// edits, case-insensitively, closest first. Names past [`MAX_CELLS`] of work
/// are not looked at.
pub(super) fn closest<'n>(typed: &str, names: impl Iterator<Item = &'n str>) -> Vec<String> {
    let typed: Vec<char> = typed.to_lowercase().chars().collect();
    let limit = (typed.len() / 3).max(2);
    let mut scored: Vec<(usize, &str)> = Vec::new();
    let mut cells = 0;
    for name in names {
        let lowered: Vec<char> = name.to_lowercase().chars().collect();
        if lowered.len().abs_diff(typed.len()) > limit {
            continue;
        }
        cells += typed.len() * lowered.len();
        if cells > MAX_CELLS {
            break;
        }
        let distance = edit_distance(&typed, &lowered);
        if distance <= limit {
            scored.push((distance, name));
        }
    }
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

    /// Five thousand names, long and alike as those of tenants are: scoring
    /// all of them would hold the thread for a good part of a second.
    #[test]
    fn a_large_catalog_is_scored_only_so_far() {
        let looked_at = |count: usize, length: usize| {
            let names: Vec<String> = (0..count).map(|n| format!("{n:0>length$}")).collect();
            let mut seen = 0;
            let typed = format!("{:0>length$}", 'x');
            let near = closest(
                &typed,
                names.iter().map(String::as_str).inspect(|_| seen += 1),
            );
            assert_eq!(near.len(), MAX_NEAR_MISSES, "{length}: {near:?}");
            seen
        };
        assert_eq!(looked_at(1_000, 20), 1_000, "an ordinary one is seen whole");
        assert!(looked_at(5_000, 200) <= MAX_CELLS / (200 * 200) + 1);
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
