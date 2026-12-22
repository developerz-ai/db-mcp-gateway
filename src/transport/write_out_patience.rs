//! How long a client is given to read its answer.

use std::time::Duration;

use tokio::time::Instant;

use crate::transport::bounds::MCP_TIMEOUT;

/// How long a client may take.
#[derive(Debug, Clone, Copy)]
pub(in crate::transport) struct Deadlines {
    /// To read one more frame, and for the whole answer beside what
    /// [`Self::bytes_per_second`] allows it.
    pub stall: Duration,
    /// What a client has to read on average, or one frame just within each
    /// stall would keep a large answer here for hours.
    pub bytes_per_second: u32,
    /// HTTP/2: for the connection to end once one of its streams has stalled.
    /// A proxy may carry other callers' streams on it. They are left the time
    /// the slowest request may take, while new ones go to a new connection.
    pub wind_down: Duration,
}

impl Default for Deadlines {
    /// 64 KiB a second is slower than any link an agent works over: what this
    /// ends is a client that does not read.
    fn default() -> Self {
        Self {
            stall: Duration::from_secs(30),
            bytes_per_second: 64 * 1024,
            wind_down: MCP_TIMEOUT,
        }
    }
}

/// The time a client has left. Only waiting for the client uses it up, not
/// what the gateway takes to make the next part of an answer.
#[derive(Debug)]
pub(super) struct Patience {
    deadlines: Deadlines,
    left: Duration,
}

impl Patience {
    pub(super) fn new(deadlines: Deadlines) -> Self {
        Self {
            deadlines,
            left: deadlines.stall,
        }
    }

    /// Wait for the client to have read. `None` when it did not in time.
    pub(super) async fn wait<T>(&mut self, read: impl Future<Output = T>) -> Option<T> {
        let started = Instant::now();
        let longest = self.left.min(self.deadlines.stall);
        let read = tokio::time::timeout(longest, read).await;
        self.left = self.left.saturating_sub(started.elapsed());
        read.ok()
    }

    /// `bytes` more were handed over, and take their time.
    pub(super) fn handed_over(&mut self, bytes: usize) {
        let seconds = bytes as f64 / f64::from(self.deadlines.bytes_per_second);
        self.left += Duration::from_secs_f64(seconds);
    }
}
