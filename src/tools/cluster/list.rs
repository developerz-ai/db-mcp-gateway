//! Lists, page by page: as far as asked, never without a bound, and saying
//! when the cluster holds more than was read.

use serde::Deserialize;
use serde_json::{Value, json};

use crate::exec::answer_memory::{AnswerMemory, Checkpoint};
use crate::exec::k8s::name::is_object_name;
use crate::exec::k8s::resource::Resource;
use crate::exec::k8s::{
    BODY_MAX_BYTES, ClusterClient, ClusterError, PAGE_OBJECTS_MAX, Page, kept_if_read, scrub, tree,
};
use crate::exec::weight::{all_to_measure, heap_bytes};

use super::top::METRICS_API;

/// Most objects asked for in one request.
const PAGE_ITEMS: usize = 500;
/// Most objects one scan looks at, and most requests it makes. One object more
/// in a page tells that there are others.
pub(super) const SCAN_ITEMS: usize = PAGE_OBJECTS_MAX - 1;
const SCAN_PAGES: usize = 20;

#[derive(Debug)]
pub(super) struct Listed<T> {
    pub items: Vec<T>,
    /// The cluster holds more than `items`.
    pub more: bool,
    /// Where a next call goes on; absent when nothing can reach the rest.
    pub next: Option<String>,
}

/// What a list keeps of one object: a JSON value, with something to sort by if
/// need be.
pub(super) trait Kept: Sized {
    fn value(&mut self) -> &mut Value;

    /// The memory this takes, as little as possible.
    fn settle(&mut self) -> usize {
        all_to_measure(self.value());
        size_of::<Self>() + heap_bytes(self.value())
    }
}

impl Kept for Value {
    fn value(&mut self) -> &mut Value {
        self
    }
}

impl<K> Kept for (K, Value) {
    fn value(&mut self) -> &mut Value {
        &mut self.1
    }
}

/// Up to `want` objects from `from` on, each scrubbed, then cut down by
/// `view`, before the next one is made of its text: what is not needed is not
/// held, nor charged to the call. All pages together stay within
/// [`BODY_MAX_BYTES`]: a page that would pass it is left for the next call,
/// and a first page that does is asked for again with fewer objects, unless
/// the API gives them all whatever is asked for. A list that fails is no
/// longer charged.
pub(super) async fn list<T: Kept>(
    client: &ClusterClient,
    target: (&str, &str),
    selectors: &[(&str, Option<&str>)],
    from: Option<&str>,
    want: usize,
    view: impl Fn(Value) -> T,
) -> Result<Listed<T>, ClusterError> {
    kept_if_read(read(client, target, selectors, from, want, view)).await
}

async fn read<T: Kept>(
    client: &ClusterClient,
    (path, kind): (&str, &str),
    selectors: &[(&str, Option<&str>)],
    from: Option<&str>,
    want: usize,
    view: impl Fn(Value) -> T,
) -> Result<Listed<T>, ClusterError> {
    let mut items = Vec::new();
    let (memory, before) = (AnswerMemory::current(), Checkpoint::here());
    let mut kept = 0;
    let mut next = from.map(str::to_owned);
    let mut room = BODY_MAX_BYTES;
    let mut page_items = PAGE_ITEMS;
    let mut begun = false;
    let pages = !path.contains(METRICS_API);
    for _ in 0..SCAN_PAGES {
        let left = want - items.len();
        let asked = left.min(page_items);
        let limit = asked.to_string();
        let mut query = vec![("limit", limit.as_str())];
        query.extend(selectors.iter().filter_map(|(k, v)| Some((*k, (*v)?))));
        query.extend(next.as_deref().map(|token| ("continue", token)));
        let text = match client.get_page(path, &query, room).await {
            Err(ClusterError::TooLarge) if items.is_empty() && asked > 1 && pages => {
                page_items = (asked / 4).max(1);
                continue;
            }
            // `next` still leads to the page that was not taken.
            Err(ClusterError::TooLarge) if !items.is_empty() => break,
            // What was read stays good; the rest is out of reach.
            Err(ClusterError::Expired) if begun => {
                return Ok(Listed {
                    items,
                    more: true,
                    next: None,
                });
            }
            text => text?,
        };
        begun = true;
        room -= text.len();
        let page = Page::of(&text)?;
        next = page.next;
        // The metrics API, for one, pays no attention to `limit`, and no token leads
        // to what is dropped here.
        let cut = page.items.len() > left;
        for item in page.items.into_iter().take(left) {
            let item = tree(item.get().as_bytes(), memory.as_ref())?;
            let mut item = view(scrub(kind, item));
            kept += item.settle();
            items.push(item);
            let held = before.keep(text.capacity() + kept);
            held.map_err(ClusterError::NoMemory)?;
        }
        drop(text);
        before.keep(kept).map_err(ClusterError::NoMemory)?;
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

/// The names of the first [`PAGE_ITEMS`] objects of a kind, from one request.
/// None for a kind whose names no list shows: a Secret is never listed, and
/// whoever writes an event names it.
pub(super) async fn names(
    client: &ClusterClient,
    resource: &Resource,
    namespace: Option<&str>,
) -> Result<Vec<String>, ClusterError> {
    #[derive(Deserialize)]
    struct Metadata {
        name: String,
    }
    #[derive(Deserialize)]
    struct Object {
        metadata: Metadata,
    }
    if !shows_names(resource.kind) {
        return Ok(Vec::new());
    }
    let path = resource.path(namespace, None)?;
    let limit = PAGE_ITEMS.to_string();
    let query = [("limit", limit.as_str())];
    let text = client
        .get_metadata_page(&path, &query, BODY_MAX_BYTES)
        .await?;
    let objects = Page::of(&text)?.items.into_iter();
    let names = objects.filter_map(|object| {
        let object: Object = serde_json::from_str(object.get()).ok()?;
        Some(object.metadata.name).filter(|name| is_object_name(name))
    });
    Ok(names.collect())
}

fn shows_names(kind: &str) -> bool {
    let shown = scrub(kind, json!({ "metadata": { "name": "a" } }));
    kind != "Secret" && shown["metadata"]["name"].is_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::k8s::resource::SERVED;

    #[test]
    fn every_kind_but_a_secret_and_an_event_shows_its_names() {
        let hidden: Vec<_> = SERVED
            .iter()
            .filter(|resource| !shows_names(resource.kind))
            .map(|resource| resource.kind)
            .collect();
        assert_eq!(hidden, ["Secret", "Event"]);
        assert!(!shows_names("Widget"));
    }
}
