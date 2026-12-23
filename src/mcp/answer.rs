//! The text of a tool result, kept as what it is made of until it is sent.
//!
//! The text is JSON, and it goes out inside a JSON string: made the plain way,
//! a 32 MiB value is copied into the text, again into the envelope and again
//! into the body, and all of that waits for the client. Here a large string
//! is moved, not copied, escaped a piece at a time on its way out, and given
//! back as it goes.

use std::fmt::Write;

use serde::{Serialize, Serializer};
use serde_json::Value;

use crate::audit::prefix_at_char_boundary;

/// A string from here on is moved into the answer; a shorter one is copied
/// into the text around it.
const MOVED_FROM_BYTES: usize = 16 * 1024;
/// How large a stretch of text grows before the next one is begun, and the
/// room it is given: what is copied into it always fits, unless much of that
/// has to be escaped.
const STRETCH_BYTES: usize = 64 * 1024;
const STRETCH_ROOM: usize = STRETCH_BYTES + MOVED_FROM_BYTES;
/// What a moved string is cut into, to be given back part by part. At this
/// size each is a mapping of its own (`MALLOC_MMAP_THRESHOLD_`), so what is
/// given back goes to the system.
const CUT_BYTES: usize = 1024 * 1024;
/// What is escaped at a time, and what a frame holds before it is sent.
const PART_BYTES: usize = 16 * 1024;
const FRAME_BYTES: usize = 48 * 1024;

#[derive(Debug)]
enum Piece {
    /// JSON, as it stands in the text.
    Json(String),
    /// The inside of a string value, or part of it; the text has it escaped.
    Str(String),
}

#[derive(Debug, Default)]
pub struct AnswerText {
    pieces: Vec<Piece>,
    /// The stretch of JSON being written, after all of `pieces`.
    open: String,
}

impl From<String> for AnswerText {
    fn from(json: String) -> Self {
        Self {
            pieces: cut(json).map(Piece::Json).collect(),
            open: String::new(),
        }
    }
}

impl AnswerText {
    /// Append `json` as it is.
    pub fn push_json(&mut self, json: &str) {
        self.stretch().push_str(json);
    }

    /// Append `value` as compact JSON, giving its memory back on the way.
    pub fn push_value(&mut self, value: Value) {
        match value {
            Value::String(text) if text.len() >= MOVED_FROM_BYTES => {
                self.push_json("\"");
                self.close_stretch();
                self.pieces.extend(cut(text).map(Piece::Str));
                self.push_json("\"");
            }
            Value::Array(items) => self.push_list('[', items, ']', Self::push_value),
            Value::Object(fields) => {
                self.push_list('{', fields, '}', |text, (key, value)| {
                    text.push_value(Value::String(key));
                    text.push_json(":");
                    text.push_value(value);
                });
            }
            scalar => {
                // Writing to a `String` cannot fail.
                let _ = write!(self.stretch(), "{scalar}");
            }
        }
    }

    /// Append `items` between `open` and `close`, each written by `push`.
    pub fn push_list<T>(
        &mut self,
        open: char,
        items: impl IntoIterator<Item = T>,
        close: char,
        push: impl Fn(&mut Self, T),
    ) {
        self.stretch().push(open);
        for (index, item) in items.into_iter().enumerate() {
            if index > 0 {
                self.stretch().push(',');
            }
            push(self, item);
        }
        self.stretch().push(close);
    }

    /// The stretch of JSON to write on, with room in it.
    fn stretch(&mut self) -> &mut String {
        if self.open.len() >= STRETCH_BYTES {
            self.close_stretch();
        }
        if self.open.capacity() == 0 {
            self.open.reserve_exact(STRETCH_ROOM);
        }
        &mut self.open
    }

    fn close_stretch(&mut self) {
        if !self.open.is_empty() {
            let mut json = std::mem::take(&mut self.open);
            json.shrink_to_fit();
            self.pieces.push(Piece::Json(json));
        }
    }

    /// The bytes this holds in memory, once the open stretch is cut to size.
    pub fn held_bytes(&self) -> usize {
        let pieces = self.pieces.iter().map(Piece::held_bytes);
        pieces.sum::<usize>() + self.open.len()
    }

    /// The text as the inside of a JSON string, a frame at a time, and how
    /// many bytes the frames add up to.
    pub fn into_frames(mut self) -> (usize, Frames) {
        self.close_stretch();
        let bytes = self.pieces.iter().map(Piece::sent_bytes).sum();
        let frames = Frames {
            left: self.held_bytes(),
            pieces: self.pieces.into_iter(),
            current: None,
        };
        (bytes, frames)
    }

    /// The whole text.
    pub fn text(&self) -> String {
        let mut text = String::with_capacity(self.held_bytes());
        for piece in &self.pieces {
            match piece {
                Piece::Json(json) => text.push_str(json),
                Piece::Str(value) => text.push_str(&escaped(value)),
            }
        }
        text.push_str(&self.open);
        text
    }
}

impl Serialize for AnswerText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.text())
    }
}

/// `text` in parts of about [`CUT_BYTES`]. Cut from its end, which gives that
/// end back at once: the parts and what is left are never more than one part
/// larger than the text was.
fn cut(mut text: String) -> impl Iterator<Item = String> {
    let mut parts = Vec::new();
    text.shrink_to_fit();
    while text.len() >= 2 * CUT_BYTES {
        let at = text.floor_char_boundary(text.len() - CUT_BYTES);
        parts.push(text.split_off(at));
        text.shrink_to_fit();
    }
    parts.push(text);
    parts.into_iter().rev()
}

impl Piece {
    fn raw(&self) -> &str {
        match self {
            Self::Json(text) | Self::Str(text) => text,
        }
    }

    fn held_bytes(&self) -> usize {
        match self {
            Self::Json(text) | Self::Str(text) => text.capacity(),
        }
    }

    /// `part` of it, as sent.
    fn escaped(&self, part: &str) -> String {
        match self {
            Self::Json(_) => escaped(part),
            Self::Str(_) => escaped(&escaped(part)),
        }
    }

    fn sent_bytes(&self) -> usize {
        // What JSON escapes, and into how many bytes: once, then twice.
        let size = |byte: u8| match byte {
            b'"' | b'\\' => (2, 4),
            b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => (2, 3),
            0..0x20 => (6, 7),
            _ => (1, 1),
        };
        let bytes = self.raw().bytes().map(size);
        match self {
            Self::Json(_) => bytes.map(|(once, _)| once).sum(),
            Self::Str(_) => bytes.map(|(_, twice)| twice).sum(),
        }
    }
}

/// `text` as the inside of a JSON string.
fn escaped(text: &str) -> String {
    let quoted = Value::from(text).to_string();
    quoted[1..quoted.len() - 1].to_owned()
}

/// See [`AnswerText::into_frames`]. A piece is dropped once it is sent.
#[derive(Debug)]
pub struct Frames {
    pieces: std::vec::IntoIter<Piece>,
    /// The piece being sent, and how much of it has been.
    current: Option<(Piece, usize)>,
    /// The memory of both.
    left: usize,
}

/// Some of an answer, as sent.
#[derive(Debug)]
pub struct Frame {
    pub bytes: Vec<u8>,
    /// What the rest of the answer holds in memory.
    pub left: usize,
}

impl Iterator for Frames {
    type Item = Frame;

    fn next(&mut self) -> Option<Frame> {
        let mut bytes = Vec::new();
        while bytes.len() < FRAME_BYTES {
            let Some((piece, sent)) = &mut self.current else {
                let Some(piece) = self.pieces.next() else {
                    break;
                };
                self.current = Some((piece, 0));
                continue;
            };
            let part = prefix_at_char_boundary(&piece.raw()[*sent..], PART_BYTES);
            bytes.extend_from_slice(piece.escaped(part).as_bytes());
            *sent += part.len();
            if *sent == piece.raw().len() {
                self.left -= piece.held_bytes();
                self.current = None;
            }
        }
        bytes.shrink_to_fit();
        let left = self.left;
        (!bytes.is_empty()).then_some(Frame { bytes, left })
    }
}

#[cfg(test)]
#[path = "answer_tests.rs"]
mod tests;
