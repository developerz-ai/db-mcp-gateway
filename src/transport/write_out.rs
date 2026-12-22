//! Writing an answer out: what its request holds is given back when the
//! client has been sent the last byte, not when the handler returns, and a
//! client that stops reading, or reads next to nothing, is cut off.
//!
//! An answer reaches the connection a few frames at a time. The connection
//! drops a frame once it is written, so a frame coming back is the client
//! reading on.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::extract::Request;
use axum::extract::State;
use axum::http::Version;
use axum::http::header::CONTENT_LENGTH;
use axum::middleware::Next;
use axum::response::Response;
use axum_server::ConnectionShutdown;
use futures::{StreamExt, stream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use super::request_id::{GatewayRequestId, REQUEST_ID_HEADER};
use crate::auth::Identity;
use crate::exec::answer_memory::{AnswerMemory, SENT_AHEAD_BYTES};
use crate::mcp::in_flight::InFlight;
pub use patience::Deadlines;
use patience::Patience;

/// How many frames the connection holds at a time, and the largest: what one
/// stalled answer keeps in memory beside itself.
const FRAMES_AHEAD: u32 = 4;
const FRAME_BYTES: usize = SENT_AHEAD_BYTES / FRAMES_AHEAD as usize;

/// The connection a request came in on and, for the log, which request it was
/// and whose.
#[derive(Debug, Clone)]
pub(super) struct Connection {
    version: Version,
    /// `None` when the server gives no handle on its connections.
    shutdown: Option<ConnectionShutdown>,
    request_id: Option<String>,
    /// `None` before authentication, and for whoever needs none.
    user_sub: Option<String>,
}

impl Connection {
    pub(super) fn of(req: &Request) -> Self {
        let extensions = req.extensions();
        let id = extensions.get::<GatewayRequestId>();
        let caller = extensions.get::<Identity>();
        Self {
            version: req.version(),
            shutdown: extensions.get().cloned(),
            request_id: id.map(GatewayRequestId::to_string),
            user_sub: caller.map(|caller| caller.user_sub.clone()),
        }
    }

    /// End the connection of a client that has stopped reading. Returns once
    /// it has let go of every frame.
    async fn end(&self, room: &Semaphore, wind_down: Duration) {
        let Some(shutdown) = &self.shutdown else {
            return;
        };
        if self.version == Version::HTTP_2 {
            shutdown.graceful_shutdown();
            if tokio::time::timeout(wind_down, all_back(room))
                .await
                .is_ok()
            {
                return;
            }
        }
        shutdown.shutdown();
        all_back(room).await;
    }
}

/// What an answer holds until it is written or given up.
#[derive(Debug)]
pub(super) struct Held {
    pub request: InFlight,
    /// Lowered by the answer itself as it is sent (`mcp_answer.rs`), down to
    /// its last frames.
    pub memory: Option<AnswerMemory>,
}

/// Marks an answer [`hold`] sees to.
#[derive(Debug, Clone, Copy)]
pub(super) struct Timed;

/// Outermost: an answer nothing holds yet, from an open route or a refusal
/// made before a permit was taken, has to be read in time too. It holds
/// nothing but itself, its task and its connection, but anybody can ask for
/// it, and over HTTP/2 a client that grants no window would keep all three.
/// For every router that is served, the metrics listener's included.
pub async fn cut_off_unread(
    State(deadlines): State<Deadlines>,
    req: Request,
    next: Next,
) -> Response {
    let connection = Connection::of(&req);
    let response = next.run(req).await;
    if response.extensions().get::<Timed>().is_some() {
        return response;
    }
    let nothing = Held {
        request: InFlight::new(()),
        memory: None,
    };
    hold(response, nothing, connection, deadlines)
}

/// `response`, keeping `held` until its body is written or given up.
pub(super) fn hold(
    response: Response,
    held: Held,
    mut connection: Connection,
    deadlines: Deadlines,
) -> Response {
    let (mut parts, body) = response.into_parts();
    if body.is_end_stream() {
        return Response::from_parts(parts, body);
    }
    parts.extensions.insert(Timed);
    // The outermost layer sees a request before it has an id, which its answer
    // then carries.
    if connection.request_id.is_none() {
        let id = parts.headers.get(REQUEST_ID_HEADER);
        let id = id.and_then(|id| id.to_str().ok());
        connection.request_id = id.map(str::to_owned);
    }
    // The stream below does not know its length.
    if let Some(length) = body.size_hint().exact() {
        parts
            .headers
            .entry(CONTENT_LENGTH)
            .or_insert_with(|| length.into());
    }
    // Room for every frame ahead and for the error that ends a cut answer.
    let (to_connection, mut frames) = mpsc::channel(FRAMES_AHEAD as usize + 1);
    tokio::spawn(write_out(body, to_connection, held, connection, deadlines));
    let frames = stream::poll_fn(move |cx| frames.poll_recv(cx));
    Response::from_parts(parts, Body::from_stream(frames))
}

type Frames = mpsc::Sender<Result<Bytes, axum::Error>>;

/// Why the writer stopped handing frames over.
#[derive(Debug, PartialEq, Eq)]
enum Fed {
    /// The body ended, in success or in an error of its own, or the
    /// connection no longer wants it.
    Done,
    /// No frame came back in time.
    Stalled,
}

async fn write_out(
    mut body: Body,
    frames: Frames,
    held: Held,
    connection: Connection,
    deadlines: Deadlines,
) {
    let room = Arc::new(Semaphore::new(FRAMES_AHEAD as usize));
    let mut patience = Patience::new(deadlines);
    let fed = tokio::select! {
        fed = feed(&mut body, &frames, &room, &mut patience) => fed,
        () = frames.closed() => Fed::Done,
    };
    // The rest of a stalled answer goes now, not with its connection.
    drop(body);
    if let Some(memory) = &held.memory {
        memory.sending(0);
    }
    if fed == Fed::Stalled {
        let cut = axum::Error::new("the client stopped reading");
        let _ = frames.try_send(Err(cut));
    }
    drop(frames);
    if fed == Fed::Stalled || !read_to_the_end(&room, &mut patience).await {
        tracing::warn!(
            request_id = connection.request_id,
            user_sub = connection.user_sub,
            stall_s = deadlines.stall.as_secs(),
            http = ?connection.version,
            "client stopped reading its answer; closing its connection"
        );
        connection.end(&room, deadlines.wind_down).await;
    }
    drop(held);
}

/// Hand `body` over in frames, each once there is room for it.
async fn feed(
    body: &mut Body,
    frames: &Frames,
    room: &Arc<Semaphore>,
    patience: &mut Patience,
) -> Fed {
    let mut data = std::mem::take(body).into_data_stream();
    while let Some(next) = data.next().await {
        let mut rest = match next {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = frames.try_send(Err(err));
                return Fed::Done;
            }
        };
        // A slice keeps the whole buffer it is cut from, and a stalled client
        // keeps a frame: cut from a large one, frames are copies.
        let shared = rest.len() > FRAME_BYTES;
        while !rest.is_empty() {
            let mut frame = rest.split_to(rest.len().min(FRAME_BYTES));
            if shared {
                frame = Bytes::copy_from_slice(&frame);
            }
            let Some(Ok(place)) = patience.wait(room.clone().acquire_owned()).await else {
                return Fed::Stalled;
            };
            patience.handed_over(frame.len());
            let frame = Bytes::from_owner(Frame {
                bytes: frame,
                _place: place,
            });
            // Never full: the channel has a place for every permit of `room`.
            if frames.try_send(Ok(frame)).is_err() {
                return Fed::Done;
            }
        }
    }
    Fed::Done
}

/// One frame the connection is writing; its place is free once it is dropped.
struct Frame {
    bytes: Bytes,
    _place: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for Frame {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Wait for the frames still with the connection. `false` when one did not
/// come back in time.
async fn read_to_the_end(room: &Semaphore, patience: &mut Patience) -> bool {
    for back in 1..=FRAMES_AHEAD {
        if patience.wait(room.acquire_many(back)).await.is_none() {
            return false;
        }
    }
    true
}

async fn all_back(room: &Semaphore) {
    // The semaphore is never closed.
    let _ = room.acquire_many(FRAMES_AHEAD).await;
}

#[path = "write_out_patience.rs"]
mod patience;

#[cfg(test)]
#[path = "write_out_tests.rs"]
mod tests;
