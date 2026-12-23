//! The answer of a list or a document that can be large, charged to its caller
//! as what a tool answers is (spec 03 §Resource safety), but all of it: nothing
//! else bounds it.

use std::io;

use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::Serialize;

use crate::exec::answer_memory::{AnswerMemory, Full};

use super::error::AdminError;
use super::validation::internal;

/// The least the text grows by.
const STEP_BYTES: usize = 8 * 1024;

/// `answer` as a response, charged until it is read. An audited read asks for
/// it before it writes its row: refused, it told nothing. Not for a write,
/// whose answer is one row and may not be refused.
pub(super) fn charged(answer: impl Serialize, request_id: &str) -> Result<Response, AdminError> {
    let mut text = Text::default();
    let written = serde_json::to_writer(&mut text, &answer);
    drop(answer);
    if let Some(full) = text.refused {
        return Err(AdminError::no_memory(full).with_request_id(request_id));
    }
    written.map_err(|err| internal("write answer", err, request_id))?;
    let mut text = text.bytes;
    text.shrink_to_fit();
    if let Some(memory) = AnswerMemory::current() {
        // Never refused: it was charged with more, and what it is made of.
        let _ = memory.hold(text.len());
    }
    Ok(([(CONTENT_TYPE, "application/json")], text).into_response())
}

/// JSON being written. Room for more of it is charged before it is taken.
#[derive(Debug, Default)]
struct Text {
    bytes: Vec<u8>,
    refused: Option<Full>,
}

impl io::Write for Text {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        if self.bytes.capacity() - self.bytes.len() < part.len() {
            // An eighth more: few steps, and little charged that is not used.
            let room = part.len().max(self.bytes.len() / 8).max(STEP_BYTES);
            AnswerMemory::charge(room).map_err(|full| {
                self.refused = Some(full);
                io::Error::from(io::ErrorKind::OutOfMemory)
            })?;
            self.bytes.reserve_exact(room);
        }
        self.bytes.extend_from_slice(part);
        Ok(part.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
#[path = "answer_tests.rs"]
mod tests;
