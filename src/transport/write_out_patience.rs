//! How long a client is given to read its answer.

use std::time::Duration;

use tokio::time::Instant;

use crate::exec::answer_memory::LARGEST_SENT_BYTES;
use crate::transport::bounds::MCP_TIMEOUT;

/// How long a client may take.
#[derive(Debug, Clone, Copy)]
pub struct Deadlines {
    /// To read one more frame, and for the whole answer beside what
    /// [`Self::bytes_per_second`] allows it.
    pub stall: Duration,
    /// What a client has to read on average, or one frame just within each
    /// stall would keep a large answer here for hours.
    pub bytes_per_second: u32,
    /// HTTP/2: for the connection to end once one of its streams has stalled.
    /// A proxy may carry other callers' streams on it. They are left the time
    /// the slowest call may take and the largest tool answer to be read, while
    /// new ones go to a new connection. An admin's export is larger than that,
    /// 80 MiB, only with an `ANSWER_MEMORY_MIB` above 160, and may then be cut
    /// off here if it is read this slowly. The stalled one cannot be ended alone:
    /// hyper asks its body for nothing, not even for an error to reset it
    /// with, until the client grants it window again.
    pub wind_down: Duration,
}

impl Default for Deadlines {
    /// 64 KiB a second is slower than any link an agent works over: what this
    /// ends is a client that does not read.
    fn default() -> Self {
        let mut deadlines = Self {
            stall: Duration::from_secs(30),
            bytes_per_second: 64 * 1024,
            wind_down: MCP_TIMEOUT,
        };
        let mut largest = Patience::new(deadlines);
        largest.handed_over(LARGEST_SENT_BYTES);
        deadlines.wind_down += largest.left;
        deadlines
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
