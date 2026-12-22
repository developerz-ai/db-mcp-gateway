//! The catalog query for what is named like a name that does not exist: a few
//! hundred of the nearest, however many there are, for `nearness` to rank.
//!
//! The target sorts by an estimate that costs it a few comparisons a name: the
//! typed one is cut into pieces, and a piece that a name lacks took an edit.
//! Privileges are looked up for the nearest alone, since each takes the target
//! a look into its catalog where a comparison takes none.

use super::lookup::literal;
use super::nearness::{TELLING, max_distance, words};

/// Names compared by the gateway: work it can do between two awaits, at the
/// longest a name can be.
const MAX_NEAR: usize = 200;

/// Names whose privileges are looked up to find those. A role that sees none
/// of so many near ones is told of none.
const MAX_CHECKED: usize = 1_000;

/// Pieces a name is cut into at most: each is looked for in every name.
const MAX_PIECES: usize = 12;

/// What a name in another schema than the one meant is taken to be off by.
const ELSEWHERE: usize = 2;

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

    /// Those named like `typed`, the nearest first, those of `schema` — of the
    /// search path without one — before others as near. `None` when it is no
    /// name to ask for.
    pub(super) fn named_like(&self, schema: Option<&str>, typed: &str) -> Option<String> {
        let typed = typed.to_lowercase();
        let quoted = literal(&typed)?;
        let meant = match schema {
            Some(schema) => format!("schema = {}", literal(schema)?),
            None => "schema = ANY (current_schemas(true)::text[])".to_owned(),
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
        let candidates = format!(
            "SELECT oid, schema, name FROM ( \
               SELECT *, 0{lacks} AS lacks, \
                 strpos({quoted}, low) > 0 OR strpos(low, {quoted}) > 0 AS part \
               FROM ( \
                 SELECT c.oid, n.nspname::text AS schema, {name}::text AS name, \
                   lower({name}) AS low, abs(length({name}) - {letters}) AS apart \
                 FROM {from} AND (abs(length({name}) - {letters}) <= {distance} \
                   OR strpos({quoted}, lower({name})) > 0{holds_word}) \
                 OFFSET 0) c \
               OFFSET 0) c \
             ORDER BY low <> {quoted}, \
               CASE WHEN part THEN 1 ELSE greatest(lacks, apart) END \
                 + CASE WHEN {meant} THEN 0 ELSE {ELSEWHERE} END, \
               NOT part, apart, name \
             LIMIT {MAX_CHECKED}",
            name = self.name,
            from = self.from,
        );
        Some(self.usable(&candidates, MAX_NEAR))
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
