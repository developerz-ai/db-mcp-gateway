//! A text as the marker's expression reads it: in ASCII, so that the expression
//! can do without Unicode. With a table of all letters in each of its 52 `\w`
//! it was too large for the fast engines of `regex`, and a search took 15 MiB
//! in every thread that masks.

use std::borrow::Cow;

use regex::Regex;

/// What a character is to the expression: a digit, a letter, a space, or
/// something else.
pub(super) const KIND: &str = r"(\d)|(\w)|(\s)";

/// Stands for every letter past ASCII. No name and no sign has one.
pub(super) const LETTER: char = 'j';

pub(super) struct Folded<'t> {
    text: Cow<'t, [u8]>,
    /// Where the character of each byte begins in the text, and where the last
    /// one ends. Empty for an ASCII text, where a byte is its own place.
    places: Vec<usize>,
}

impl<'t> Folded<'t> {
    pub(super) fn new(kind: &Regex, text: &'t str) -> Self {
        if text.is_ascii() {
            return Self {
                text: Cow::Borrowed(text.as_bytes()),
                places: Vec::new(),
            };
        }
        let places = text.char_indices().map(|(place, _)| place);
        Self {
            text: text.chars().map(|c| in_ascii(kind, c) as u8).collect(),
            places: places.chain([text.len()]).collect(),
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        &self.text
    }

    /// Where in the text the byte `at` came from.
    pub(super) fn place(&self, at: usize) -> usize {
        self.places.get(at).copied().unwrap_or(at)
    }
}

/// `character`, or one of ASCII that the expression treats the same.
fn in_ascii(kind: &Regex, character: char) -> char {
    match character {
        _ if character.is_ascii() => character,
        // The two that `(?i)` takes for a letter of ASCII.
        '\u{212a}' => 'k',
        '\u{17f}' => 's',
        _ => {
            let character = character.to_string();
            let kind = kind.captures(&character);
            let is = |group| kind.as_ref().is_some_and(|kind| kind.get(group).is_some());
            match () {
                () if is(1) => '6',
                () if is(2) => LETTER,
                () if is(3) => '\x0b',
                () => '\x02',
            }
        }
    }
}
