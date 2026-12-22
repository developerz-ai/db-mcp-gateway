//! The catalog query for what is named like a name that does not exist: a few
//! hundred of the nearest, however many there are, for `nearness` to rank.
//!
//! The target sorts by the fewest edits a name can be away, which costs it a
//! few comparisons: a letter of the typed one that the name lacks took an edit,
//! and so did every two pieces of it. It sorts names, not what has them:
//! however many schemas or overloads share one, that takes one place.
//! Privileges are looked up for the nearest alone, since each takes the target
//! a look into its catalog where a comparison takes none.

use super::lookup::literal;
use super::nearness::{TELLING, max_distance, words};

/// Rows the gateway compares: work it can do between two awaits, at the
/// longest a name can be.
const MAX_NEAR: usize = 200;

/// Names whose privileges are looked up to find those. A role that sees none
/// of so many near ones is told of none.
const MAX_CHECKED: usize = 1_000;

/// Pieces a name is cut into at most: each is looked for in every name.
const MAX_PIECES: usize = 12;

/// Edits a name that holds the typed one, or is part of it, counts for.
const PART: usize = 2;

/// What there is one kind of in the catalog.
pub(super) struct Object {
    /// The first column of its rows, which `lookup` tells them by.
    pub(super) kind: &'static str,
    /// `c` and its schema `n`, those a statement could mean.
    pub(super) from: &'static str,
    pub(super) name: &'static str,
    /// Whether the search path finds the one with this `oid`.
    pub(super) visible: &'static str,
    /// Whether the role may use it.
    pub(super) privilege: &'static str,
    /// Those of one name that are told at most.
    pub(super) alike: usize,
}

impl Object {
    /// The rows of `candidates`, each with its `oid`, `schema` and `name`,
    /// that the role may use: the first `limit`, in their order. The privilege
    /// is looked up row by row until then.
    pub(super) fn usable(&self, candidates: &str, limit: usize) -> String {
        let Self {
            kind,
            visible,
            privilege,
            ..
        } = self;
        format!(
            "SELECT '{kind}', schema, \
               CASE WHEN {visible} THEN quote_ident(name) \
                 ELSE quote_ident(schema) || '.' || quote_ident(name) END, \
               name, '', NULL::text \
             FROM ({candidates}) c WHERE {privilege} LIMIT {limit}"
        )
    }

    /// Those named like `typed`, the nearest names first, and of one name those
    /// in `schema`, or on the search path without one. `None` when it is no
    /// name to ask for.
    ///
    /// However many names hold the typed one or are part of it, one that is an
    /// edit away comes before them.
    pub(super) fn named_like(&self, schema: Option<&str>, typed: &str) -> Option<String> {
        let typed = typed.to_lowercase();
        let quoted = literal(&typed)?;
        let meant = match schema {
            Some(schema) => format!("n.nspname = {}", literal(schema)?),
            None => "n.nspname = ANY (current_schemas(true))".to_owned(),
        };
        let letters = typed.chars().count();
        let distance = max_distance(letters);
        // Nothing in them needs escaping when nothing in `typed` does.
        let lacks: String = pieces(&typed)
            .iter()
            .map(|piece| format!(" + (strpos(low, '{piece}') = 0)::int"))
            .collect();
        let holds_word: String = words(&typed)
            .chain((letters >= TELLING).then_some(typed.as_str()))
            .map(|word| format!(" OR strpos(lower({}), '{word}') > 0", self.name))
            .collect();
        let (name, from) = (self.name, self.from);
        let names = format!(
            "SELECT name FROM ( \
               SELECT *, (0{lacks}) AS lacks, \
                 greatest(abs(length(low) - {letters}), length(translate({quoted}, low, ''))) \
                   AS apart, \
                 strpos({quoted}, low) > 0 OR strpos(low, {quoted}) > 0 AS part \
               FROM ( \
                 SELECT {name} AS name, lower({name}) AS low, bool_or({meant}) AS here \
                 FROM {from} AND (abs(length({name}) - {letters}) <= {distance} \
                   OR strpos({quoted}, lower({name})) > 0{holds_word}) \
                 GROUP BY {name} OFFSET 0) c \
               OFFSET 0) c \
             ORDER BY least(greatest(apart, (lacks + 1) / 2), CASE WHEN part THEN {PART} END), \
               NOT here, lacks, name \
             LIMIT {MAX_CHECKED}"
        );
        let alike = format!(
            "SELECT c.oid, n.nspname::text AS schema, {name}::text AS name \
             FROM {from} AND {name} = near.name ORDER BY NOT ({meant}) OFFSET 0"
        );
        let alike = self.usable(&alike, self.alike);
        Some(format!(
            "SELECT alike.* FROM ({names}) near, LATERAL ({alike}) alike LIMIT {MAX_NEAR}"
        ))
    }
}

/// `typed` in at most [`MAX_PIECES`] of the same length, two letters or more;
/// what is left over at the end is in none.
fn pieces(typed: &str) -> Vec<String> {
    let letters: Vec<char> = typed.chars().collect();
    letters
        .chunks_exact(letters.len().div_ceil(MAX_PIECES).max(2))
        .map(|piece| piece.iter().collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_cut_into_few_pieces() {
        assert_eq!(pieces("ordres"), ["or", "dr", "es"]);
        assert_eq!(pieces("été_2"), ["ét", "é_"]);
        assert_eq!(pieces("n"), Vec::<String>::new());
        for letters in 1..=63 {
            let pieces = pieces(&"a".repeat(letters));
            assert!(pieces.len() <= MAX_PIECES, "{letters}: {}", pieces.len());
        }
    }
}
