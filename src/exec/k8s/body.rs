//! Reading what a cluster answers. What a read brings is charged to the call
//! while it comes in, in time to refuse the rest; what is dropped again is not
//! charged any longer.

use reqwest::Response;
use serde_json::Value;

use super::ClusterError;
use super::tree::tree;
use crate::exec::answer_memory::{AnswerMemory, Checkpoint};

/// A whole body as JSON, charged to `memory`: `None` for the reply to a
/// change, which has been made and must not read as failed.
pub(super) async fn read_json(
    response: Response,
    max: usize,
    memory: Option<&AnswerMemory>,
) -> Result<Value, ClusterError> {
    kept_if_read(async {
        let text = read_whole(response, max, memory).await?;
        let tree = tree(&text, memory)?;
        if let Some(memory) = memory {
            memory.shrink(text.capacity());
        }
        Ok(tree)
    })
    .await
}

/// A whole body, or [`ClusterError::TooLarge`] past `max` bytes.
pub(super) async fn read_whole(
    response: Response,
    max: usize,
    memory: Option<&AnswerMemory>,
) -> Result<Vec<u8>, ClusterError> {
    kept_if_read(async {
        match read_capped(response, max, memory).await? {
            (_, true) => Err(ClusterError::TooLarge),
            (body, false) => Ok(body),
        }
    })
    .await
}

/// At most `max` bytes of the body, and whether there was more. The buffer is
/// charged by its capacity, each time before it grows.
pub(super) async fn read_capped(
    mut response: Response,
    max: usize,
    memory: Option<&AnswerMemory>,
) -> Result<(Vec<u8>, bool), ClusterError> {
    kept_if_read(async {
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| ClusterError::from_transport(&err))?
        {
            let taken = chunk.len().min(max - body.len());
            let (needed, room) = (body.len() + taken, body.capacity());
            if needed > room {
                let larger = needed.max(2 * room).min(max);
                if let Some(memory) = memory {
                    memory.grow(larger - room).map_err(ClusterError::NoMemory)?;
                }
                body.reserve_exact(larger - body.len());
            }
            body.extend_from_slice(&chunk[..taken]);
            if taken < chunk.len() {
                return Ok((body, true));
            }
        }
        Ok((body, false))
    })
    .await
}

/// `read`, whose charge ends with it when it fails: nothing of it is kept.
pub async fn kept_if_read<T>(
    read: impl Future<Output = Result<T, ClusterError>>,
) -> Result<T, ClusterError> {
    let before = Checkpoint::here();
    let read = read.await;
    if read.is_err() {
        before.restore();
    }
    read
}
