//! Shared `?limit=&offset=` parsing for the admin list endpoints.
//!
//! The three list handlers previously fetched every live row (#136). They now
//! take a bounded window; this is the query-string half of that, kept in one
//! place so `/users`, `/databases` and `/grants` can't drift apart on defaults
//! or clamping.

use axum::extract::Query;
use axum::http::Uri;
use serde::Deserialize;
use url::form_urlencoded;

use super::error::AdminError;
use crate::audit::prefix_at_char_boundary;
use crate::state::permissions::Page;

/// How many ignored keys one warning names, and how much of each: the caller
/// chose them.
const NAMED_KEYS: usize = 8;
const NAMED_KEY_BYTES: usize = 64;

/// A malformed `?limit=`/`?offset=` (or any unparseable query string) on an
/// admin list endpoint. Shared by all three so the wording stays identical.
pub fn invalid_query(request_id: &str) -> AdminError {
    AdminError::invalid("invalid query parameters").with_request_id(request_id)
}

/// `?limit=&offset=` on a list endpoint. Both optional.
///
/// Out-of-range `limit` is clamped rather than rejected (see [`Page::new`]),
/// matching how the gateway treats every other caller-supplied bound. A
/// non-numeric value is a genuine client mistake and surfaces as Axum's
/// `Query` rejection, which [`PageQuery::read`] translates to
/// `invalid_request`.
#[derive(Debug, Default, Deserialize)]
pub struct PageQuery {
    #[serde(default)]
    pub limit: Option<u32>,
    #[serde(default)]
    pub offset: Option<u32>,
}

impl PageQuery {
    pub const KEYS: [&str; 2] = ["limit", "offset"];

    /// The window `uri` asks for. A key that means nothing here is ignored,
    /// as in every 2.x, and named in a warning: 3.0 refuses it, since a client
    /// that misspells `offset` reads the first page for ever.
    pub fn read(uri: &Uri, request_id: &str) -> Result<Page, AdminError> {
        let Query(query) =
            Query::<Self>::try_from_uri(uri).map_err(|_| invalid_query(request_id))?;
        let ignored = ignored_keys(uri.query().unwrap_or_default());
        if !ignored.is_empty() {
            tracing::warn!(
                request_id,
                ?ignored,
                "unknown query parameters ignored; 3.0 will refuse them"
            );
        }
        Ok(query.to_page())
    }

    pub fn to_page(&self) -> Page {
        Page::new(self.limit, self.offset)
    }
}

/// The first few keys of `query` that no list reads.
fn ignored_keys(query: &str) -> Vec<String> {
    form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| !PageQuery::KEYS.contains(&key.as_ref()))
        .take(NAMED_KEYS)
        .map(|(key, _)| prefix_at_char_boundary(&key, NAMED_KEY_BYTES).to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_key_is_ignored_and_named_without_its_value() {
        let page = |query: &str| {
            let uri: Uri = format!("/admin/v1/users?{query}").parse().unwrap();
            PageQuery::read(&uri, "req-1").map(|page| (page.limit(), page.offset()))
        };
        assert_eq!(page("limit=5&ofset=7&offset=9").ok(), Some((5, 9)));
        assert!(page("limit=five").is_err());

        assert_eq!(ignored_keys("limit=5&ofset=7&offset=9"), ["ofset"]);
        let long = format!("{}=1&", "k".repeat(1000)).repeat(100);
        let named = ignored_keys(&long);
        assert_eq!(named.len(), NAMED_KEYS);
        assert!(named.iter().all(|key| key.len() == NAMED_KEY_BYTES));
    }

    #[test]
    fn absent_params_use_the_default_window() {
        let page = PageQuery::default().to_page();
        assert_eq!(page.limit(), i64::from(Page::DEFAULT_LIMIT));
        assert_eq!(page.offset(), 0);
    }

    #[test]
    fn oversized_limit_is_clamped_not_rejected() {
        let page = PageQuery {
            limit: Some(u32::MAX),
            offset: None,
        }
        .to_page();
        assert_eq!(page.limit(), i64::from(Page::MAX_LIMIT));
    }

    /// A zero limit would spend a round trip to return nothing; clamp it to a
    /// usable minimum instead.
    #[test]
    fn zero_limit_is_clamped_to_one() {
        let page = PageQuery {
            limit: Some(0),
            offset: None,
        }
        .to_page();
        assert_eq!(page.limit(), 1);
    }

    #[test]
    fn offset_passes_through() {
        let page = PageQuery {
            limit: Some(10),
            offset: Some(250),
        }
        .to_page();
        assert_eq!((page.limit(), page.offset()), (10, 250));
    }
}
