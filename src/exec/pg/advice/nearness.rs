//! How near an existing name is to one the caller typed.

/// Ranks at and above this are names related to the typed one, not typos of
/// it.
const RELATED: usize = 1_000;

/// Shortest name, or part of one, that says something by standing in another.
const TELLING: usize = 3;

/// `name`'s rank among those meant by `typed`, 0 for the same name in another
/// case, or `None` when it is not one. A typo comes before a name that
/// contains the other (`email`, `user_email`), which comes before one that
/// shares a word (`created_on`, `created_ts`).
pub(super) fn rank(typed: &str, name: &str) -> Option<usize> {
    let (typed, name) = (typed.to_lowercase(), name.to_lowercase());
    let distance = edit_distance(&typed, &name);
    if distance <= max_distance(&typed) {
        return Some(distance);
    }
    let telling = |word: &str| word.chars().count() >= TELLING;
    if telling(&typed) && telling(&name) && (typed.contains(&name) || name.contains(&typed)) {
        return Some(RELATED + distance);
    }
    let shared = typed
        .split('_')
        .filter(|word| word.chars().count() > TELLING)
        .any(|word| name.split('_').any(|other| other == word));
    shared.then_some(2 * RELATED + distance)
}

/// Edits allowed between a typed name and the one meant. Few letters are a
/// few edits from anything.
pub(super) fn max_distance(typed: &str) -> usize {
    match typed.chars().count() {
        0 | 1 => 0,
        2..=4 => 1,
        letters => (letters / 3).max(2),
    }
}

/// Optimal-string-alignment distance: insertions, deletions, substitutions
/// and adjacent transpositions (`usres` → `users` is one edit).
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut before: Vec<usize> = vec![0; b.len() + 1];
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
    fn transposition_is_one_edit() {
        assert_eq!(edit_distance("usres", "users"), 1);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("same", "same"), 0);
    }

    #[test]
    fn a_typo_ranks_before_a_related_name() {
        for (typed, nearest_first, unrelated) in [
            ("Usres", vec!["users", "user"], vec!["orders", "usage", "u"]),
            (
                "email",
                vec!["EMAIL", "emails", "user_email"],
                vec!["name", "id"],
            ),
            (
                "created_on",
                vec!["created_at", "created_timestamp"],
                vec!["updated"],
            ),
            ("customer_name", vec!["name", "name_of_shop"], vec!["id"]),
            ("n", vec!["N"], vec!["id", "no", "name"]),
            ("id", vec!["id", "idx"], vec!["name", "user_id"]),
        ] {
            let ranks: Vec<_> = nearest_first.iter().map(|name| rank(typed, name)).collect();
            assert!(ranks.iter().all(Option::is_some), "{typed}: {ranks:?}");
            assert!(ranks.is_sorted(), "{typed}: {ranks:?}");
            for name in unrelated {
                assert_eq!(rank(typed, name), None, "{typed}: {name}");
            }
        }
    }
}
