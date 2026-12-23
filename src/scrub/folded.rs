//! A text as the marker's expression reads it: without the letters of other
//! scripts, so that the expression can do without a table of them. With one in
//! each of its 52 `\w` it was too large for the fast engines of `regex`, and a
//! search took 15 MiB in every thread that masks.

use std::borrow::Cow;

use regex::Regex;

/// What stays as it is: ASCII, digits, and the two letters that `(?i)` takes
/// for an `s` and a `k`. No character of ASCII is quite the same as those: a `6`
/// also stands in `&#61;`, and an `s` is one where case counts too. Then a
/// letter, a space, or something else.
pub(super) const KIND: &str = r"([\x00-\x7f\d\x{17f}\x{212a}])|(\w)|(\s)";

/// `\w` of a folded text, valid inside a class too.
const WORD: &str = r"[0-9A-Za-z_\d\x{17f}\x{212a}]";

/// Stands for every other letter. No name and no sign has one.
pub(super) const LETTER: char = 'j';

pub(super) struct Folded<'t> {
    text: Cow<'t, str>,
    /// For each byte where its character begins in the text, and where the last
    /// one ends. Empty for an ASCII text, where a byte is its own place.
    places: Vec<usize>,
}

/// `pattern` for a folded text.
pub(super) fn expression(pattern: &str) -> String {
    pattern.replace(r"\w", WORD)
}

impl<'t> Folded<'t> {
    pub(super) fn new(kind: &Regex, text: &'t str) -> Self {
        if text.is_ascii() {
            return Self {
                text: Cow::Borrowed(text),
                places: Vec::new(),
            };
        }
        let mut folded = String::with_capacity(text.len());
        let mut places = Vec::with_capacity(text.len() + 1);
        for (place, character) in text.char_indices() {
            folded.push(fold(kind, character));
            places.resize(folded.len(), place);
        }
        places.push(text.len());
        Self {
            text: Cow::Owned(folded),
            places,
        }
    }

    pub(super) fn text(&self) -> &str {
        &self.text
    }

    /// Where in the text the character at `at` came from.
    pub(super) fn place(&self, at: usize) -> usize {
        self.places.get(at).copied().unwrap_or(at)
    }
}

/// `character`, or one of ASCII that is the same to the expression.
fn fold(kind: &Regex, character: char) -> char {
    let text = character.to_string();
    let kind = kind.captures(&text);
    let is = |group| kind.as_ref().is_some_and(|kind| kind.get(group).is_some());
    match () {
        () if is(1) => character,
        () if is(2) => LETTER,
        () if is(3) => '\x0b',
        () => '\x02',
    }
}
