//! An in-memory `tracing` writer: a test installs a subscriber writing here
//! and reads back the lines it logged. The library's own tests use this file
//! too (`src/lib.rs`).

use std::sync::{Arc, LazyLock, Mutex};

use tracing::{Dispatch, subscriber::NoSubscriber};
use tracing_subscriber::fmt::MakeWriter;

/// While a process has a single subscriber, `tracing` asks only the thread that
/// comes to a log line first whether anybody wants it, and keeps the answer. A
/// thread without a subscriber, of another test for one, then turns the line
/// off for the test that waits for it. With a second one it asks them all.
static SECOND: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(NoSubscriber::default()));

#[derive(Clone)]
pub struct BufWriter(pub Arc<Mutex<Vec<u8>>>);

impl Default for BufWriter {
    fn default() -> Self {
        LazyLock::force(&SECOND);
        Self(Arc::default())
    }
}

impl BufWriter {
    /// Everything written so far, as UTF-8.
    pub fn contents(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl std::io::Write for BufWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for BufWriter {
    type Writer = Self;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}
