//! Lists, page by page: as far as asked, never without a bound, and saying
//! when the cluster holds more than was read.

use serde_json::Value;

use crate::exec::k8s::{BODY_MAX_BYTES, ClusterClient, ClusterError, scrub};

/// Most objects asked for in one request.
const PAGE_ITEMS: usize = 500;
/// Most objects one scan looks at, and most requests it makes.
pub(super) const SCAN_ITEMS: usize = 5000;
const SCAN_PAGES: usize = 20;

#[derive(Debug)]
pub(super) struct Listed<T> {
    pub items: Vec<T>,
    /// The cluster holds more than `items`.
    pub more: bool,
    /// Where a next call goes on; absent when nothing can reach the rest.
    pub next: Option<String>,
}

/// Up to `want` objects from `from` on, each scrubbed, then cut down by
/// `view`, so what is not needed is not held. All pages together stay within
/// [`BODY_MAX_BYTES`]: a page that would pass it is left for the next call.
pub(super) async fn list<T>(
    client: &ClusterClient,
    (path, kind): (&str, &str),
    selectors: &[(&str, Option<&str>)],
    from: Option<&str>,
    want: usize,
    view: impl Fn(Value) -> T,
) -> Result<Listed<T>, ClusterError> {
    let mut items = Vec::new();
    let mut next = from.map(str::to_owned);
    let mut room = BODY_MAX_BYTES;
    for page in 0..SCAN_PAGES {
        let left = want - items.len();
        let limit = left.min(PAGE_ITEMS).to_string();
        let mut query = vec![("limit", limit.as_str())];
        query.extend(selectors.iter().filter_map(|(k, v)| Some((*k, (*v)?))));
        query.extend(next.as_deref().map(|token| ("continue", token)));
        let (mut answer, size) = match client.get_page(path, &query, room).await {
            // `next` still leads to the page that was not taken.
            Err(ClusterError::TooLarge) if page > 0 => break,
            // What was read stays good; the rest is out of reach.
            Err(ClusterError::Expired) if page > 0 => {
                return Ok(Listed {
                    items,
                    more: true,
                    next: None,
                });
            }
            page => page?,
        };
        room -= size;
        let token = answer["metadata"]["continue"].as_str();
        next = token.filter(|t| !t.is_empty()).map(str::to_owned);
        let Some(Value::Array(found)) = answer.get_mut("items").map(Value::take) else {
            return Err(ClusterError::Malformed);
        };
        // Not every API behind the server honours `limit`, and no token leads
        // to what is dropped here.
        let cut = found.len() > left;
        let found = found.into_iter().take(left);
        items.extend(found.map(|item| view(scrub(kind, item))));
        if cut {
            return Ok(Listed {
                items,
                more: true,
                next: None,
            });
        }
        if next.is_none() || items.len() == want {
            break;
        }
    }
    Ok(Listed {
        items,
        more: next.is_some(),
        next,
    })
}
