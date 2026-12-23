//! How near an existing name is to one the caller typed.

/// Ranks at and above this are names related to the typed one, not typos of
/// it.
const RELATED: usize = 1_000;

/// Letters compared: more than a name of the target has (`NAMEDATALEN - 1`).
const MAX_LETTERS: usize = 64;

/// Shortest name that says something by standing in another.
pub(super) const TELLING: usize = 3;

/// A name typed by the caller, which others are ranked by.
///
/// A whole answer of the catalog is ranked by the thread that read it, with
/// nothing to abandon, so a name must cost next to nothing: the distance is
/// worked out for all letters of the typed one at a time ([`Self::distance`]).
pub(super) struct Typed {
    name: String,
    letters: usize,
    /// Each letter once, with a bit for every place it stands at.
    places: Vec<(char, u64)>,
}

impl Typed {
    pub(super) fn new(typed: &str) -> Self {
        let name = typed.to_lowercase();
        let mut places: Vec<(char, u64)> = Vec::new();
        for (at, letter) in name.chars().enumerate().take(MAX_LETTERS) {
            match places.iter_mut().find(|(known, _)| *known == letter) {
                Some((_, bits)) => *bits |= 1 << at,
                None => places.push((letter, 1 << at)),
            }
        }
        Self {
            letters: name.chars().count().min(MAX_LETTERS),
            name,
            places,
        }
    }

    /// `name`'s rank among those meant, 0 for the same name in another case,
    /// or `None` when it is not one. A typo comes before a name that contains
    /// the other (`email`, `user_email`), which comes before one that shares a
    /// word (`created_on`, `created_ts`).
    pub(super) fn rank(&self, name: &str) -> Option<usize> {
        let name = name.to_lowercase();
        let others = name.chars().count();
        let apart = self.letters.abs_diff(others);
        let most = max_distance(self.letters);
        if apart <= most {
            let distance = self.distance(&name);
            if distance <= most {
                return Some(distance);
            }
        }
        let telling = self.letters.min(others) >= TELLING;
        if telling && (self.name.contains(&name) || name.contains(&self.name)) {
            return Some(RELATED + apart);
        }
        let shared = words(&self.name).any(|word| name.split('_').any(|other| other == word));
        shared.then_some(2 * RELATED + apart)
    }

    /// Optimal-string-alignment distance: insertions, deletions, substitutions
    /// and adjacent transpositions (`usres` → `users` is one edit).
    ///
    /// Hyyrö's bit-vector form of the usual table: a column of it is held as
    /// the places where it goes `up` or `down` by one from letter to letter.
    fn distance(&self, name: &str) -> usize {
        let Some(last) = self.letters.checked_sub(1) else {
            return name.chars().count();
        };
        let mut distance = self.letters;
        let (mut up, mut down) = (u64::MAX, 0);
        let (mut diagonal, mut before) = (0_u64, 0);
        for letter in name.chars() {
            let known = self.places.iter().find(|(known, _)| *known == letter);
            let same = known.map_or(0, |(_, bits)| *bits);
            let swapped = ((!diagonal & same) << 1) & before;
            diagonal = ((same & up).wrapping_add(up) ^ up) | same | down | swapped;
            let (right_up, right_down) = (down | !(diagonal | up), diagonal & up);
            distance += usize::from(right_up >> last & 1 == 1);
            distance -= usize::from(right_down >> last & 1 == 1);
            let (right_up, right_down) = (right_up << 1 | 1, right_down << 1);
            up = right_down | !(diagonal | right_up);
            down = right_up & diagonal;
            before = same;
        }
        distance
    }
}

/// The words of `typed` that relate it to another name with one of them.
pub(super) fn words(typed: &str) -> impl Iterator<Item = &str> {
    typed
        .split('_')
        .filter(|word| word.chars().count() > TELLING)
}

/// Edits allowed between a typed name and the one meant. Few letters are a
/// few edits from anything.
pub(super) fn max_distance(letters: usize) -> usize {
    match letters {
        0 | 1 => 0,
        2..=4 => 1,
        _ => (letters / 3).max(2),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use proptest::prelude::*;

    use super::super::lookup::MAX_COLUMNS;
    use super::super::statement::tests::SOON;
    use super::*;

    /// The distance by its definition, one cell of the table after another.
    fn by_table(a: &str, b: &str) -> usize {
        let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
        let mut table = vec![vec![0; b.len() + 1]; a.len() + 1];
        for i in 0..=a.len() {
            for j in 0..=b.len() {
                if i == 0 || j == 0 {
                    table[i][j] = i + j;
                    continue;
                }
                let changed = table[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]);
                let mut least = changed.min(table[i - 1][j] + 1).min(table[i][j - 1] + 1);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    least = least.min(table[i - 2][j - 2] + 1);
                }
                table[i][j] = least;
            }
        }
        table[a.len()][b.len()]
    }

    fn rank(typed: &str, name: &str) -> Option<usize> {
        Typed::new(typed).rank(name)
    }

    #[test]
    fn transposition_is_one_edit() {
        for (a, b, edits) in [
            ("usres", "users", 1),
            ("", "abc", 3),
            ("abc", "", 3),
            ("kitten", "sitting", 3),
            ("same", "same", 0),
        ] {
            assert_eq!(Typed::new(a).distance(b), edits, "{a} {b}");
        }
    }

    proptest! {
        /// Of names as long as a target can have, or of few letters so that
        /// they are near.
        #[test]
        fn the_distance_is_that_of_the_table(
            a in "[abé]{0,63}|[a-c_]{1,8}",
            b in "[abé]{0,63}|[a-c_]{1,8}",
        ) {
            prop_assert_eq!(Typed::new(&a).distance(&b), by_table(&a, &b));
        }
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

    /// As many names as the catalog answers, each as long as a name can be and
    /// one the distance has to be worked out for: done where it is asked, so
    /// it must be over at once.
    #[test]
    fn a_whole_answer_is_ranked_at_once() {
        let typed = "ab".repeat(31);
        let names: Vec<String> = (0..MAX_COLUMNS)
            .map(|at| format!("{at:04}{}", "ba".repeat(29)))
            .collect();
        let started = Instant::now();
        let typed = Typed::new(&typed);
        let near = names.iter().filter(|name| typed.rank(name).is_some());
        assert_eq!(near.count(), MAX_COLUMNS);
        let took = started.elapsed();
        println!("{MAX_COLUMNS} names ranked in {took:?}");
        assert!(took < SOON, "{took:?}");
    }
}
