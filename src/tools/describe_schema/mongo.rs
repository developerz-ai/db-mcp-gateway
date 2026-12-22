//! Mongo's `describe_schema` shape: one entry per collection. The adapter
//! answers one row per collection, `[database, collection, type]`, plus
//! `indexes` at `columns` and `full`, plus `sample` at `full` (see
//! `DbAdapter::describe_schema`).

use serde::Serialize;
use serde_json::Value;

use crate::exec::ExecResult;

use super::super::DATA_NOTICE;
use super::super::tabular::caps::MaxBytes;
use super::Detail;
use super::pg::Listing;
use super::size::{Completeness, Listed, fit};

/// Why a `full` answer has no `sample`: sampling reads documents.
const SAMPLE_NEEDS_QUERY_READ: &str =
    "fields are inferred from sampled documents, which needs query_read; listed without them";

/// A `search` looks only through what the listing reads, so past its cap it
/// finds nothing. `names` reads the most.
const SCAN_CUT: &str = "the database holds more collections than one call reads, so there are some \
                        that are not named here: reach one with `table` set to its exact name";
const SCAN_CUT_AT_FULL: &str = "the database holds more collections than one call reads at this \
                                `detail`, so there are some that are not named here: find one \
                                with a `search` at `detail`: \"names\", which reads more of them, \
                                or set `table` to its exact name";

#[derive(Debug, Serialize)]
struct CollectionView<'a> {
    database: &'a str,
    name: &'a str,
    /// `collection`, `view`, `timeseries`, …
    #[serde(rename = "type")]
    kind: &'a str,
    /// `{name, key, unique}` per index, passed through; empty for a view.
    #[serde(skip_serializing_if = "Option::is_none")]
    indexes: Option<&'a Value>,
    /// `{sampled, fields: [{name, types, count}], truncated}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    sample: Option<&'a Value>,
}

impl Listed for CollectionView<'_> {
    fn schema(&self) -> Option<&str> {
        None
    }

    fn name(&self) -> &str {
        self.name
    }
}

#[derive(Debug, Serialize)]
struct DescribeCollectionsResult<'a> {
    /// Set with collections, listed or only named in `omitted` and `hint`.
    #[serde(skip_serializing_if = "Option::is_none")]
    data_notice: Option<&'static str>,
    #[serde(flatten)]
    completeness: Completeness,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<&'static str>,
    collections: Vec<CollectionView<'a>>,
}

/// `unsampled`: a `full` call answered at `columns` for want of `query_read`.
/// `on_miss`: the hint when nothing matched.
pub(super) fn render(
    detail: Detail,
    result: &ExecResult,
    unsampled: bool,
    max_bytes: Option<MaxBytes>,
    on_miss: Option<String>,
) -> Result<Listing, ()> {
    let mut collections = result
        .rows
        .iter()
        .map(|row| collection_view(detail, row))
        .collect::<Result<Vec<_>, ()>>()?;
    // Before the cut: what it drops is still named.
    let data_notice = (!collections.is_empty()).then_some(DATA_NOTICE);
    let scan_cut = match detail {
        Detail::Full => SCAN_CUT_AT_FULL,
        Detail::Names | Detail::Columns => SCAN_CUT,
    };
    let scan_cut = result.truncated.then_some(scan_cut);
    let mut completeness = fit(&mut collections, max_bytes, scan_cut);
    completeness.hint = completeness.hint.or(on_miss);
    let (count, truncated) = (collections.len(), completeness.truncated);
    let payload = DescribeCollectionsResult {
        data_notice,
        completeness,
        note: unsampled.then_some(SAMPLE_NEEDS_QUERY_READ),
        collections,
    };
    let text = serde_json::to_string(&payload).map_err(|_| ())?;
    Ok(Listing {
        count,
        truncated,
        text,
    })
}

fn collection_view(detail: Detail, row: &[Value]) -> Result<CollectionView<'_>, ()> {
    let (head, indexes, sample) = match (detail, row) {
        (Detail::Names, [_, _, _]) => (row, None, None),
        (Detail::Columns, [head @ .., indexes @ Value::Array(_)]) => (head, Some(indexes), None),
        (
            Detail::Full,
            [
                head @ ..,
                indexes @ Value::Array(_),
                sample @ Value::Object(_),
            ],
        ) => (head, Some(indexes), Some(sample)),
        _ => return Err(()),
    };
    let [database, name, kind] = head else {
        return Err(());
    };
    Ok(CollectionView {
        database: database.as_str().ok_or(())?,
        name: name.as_str().ok_or(())?,
        kind: kind.as_str().ok_or(())?,
        indexes,
        sample,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn result(rows: Vec<Vec<Value>>) -> ExecResult {
        ExecResult {
            columns: Vec::new(),
            column_types: Vec::new(),
            rows,
            truncated: false,
            elapsed_ms: 0,
            rows_affected: None,
        }
    }

    fn rendered(detail: Detail, rows: Vec<Vec<Value>>, unsampled: bool) -> Value {
        let listing = render(detail, &result(rows), unsampled, None, None).expect("renders");
        serde_json::from_str(&listing.text).expect("JSON")
    }

    #[test]
    fn collections_carry_their_indexes() {
        let indexes = json!([{ "name": "_id_", "key": { "_id": 1 }, "unique": true }]);
        let rows = vec![vec![
            json!("app"),
            json!("orders"),
            json!("collection"),
            indexes.clone(),
        ]];
        let rendered = rendered(Detail::Columns, rows, false);
        assert_eq!(rendered["collections"][0]["name"], "orders");
        assert_eq!(rendered["collections"][0]["type"], "collection");
        assert_eq!(rendered["collections"][0]["indexes"], indexes);
        assert_eq!(rendered["truncated"], false);
        assert!(rendered.get("note").is_none());
        assert!(rendered["collections"][0].get("sample").is_none());
    }

    #[test]
    fn names_and_full_shapes() {
        let names = rendered(
            Detail::Names,
            vec![vec![json!("app"), json!("o"), json!("view")]],
            false,
        );
        assert_eq!(
            names["collections"][0],
            json!({ "database": "app", "name": "o", "type": "view" })
        );
        let sample = json!({ "sampled": 1, "fields": [], "truncated": false });
        let full = rendered(
            Detail::Full,
            vec![vec![
                json!("app"),
                json!("o"),
                json!("collection"),
                json!([]),
                sample.clone(),
            ]],
            false,
        );
        assert_eq!(full["collections"][0]["sample"], sample);
        let downgraded = rendered(
            Detail::Columns,
            vec![vec![
                json!("app"),
                json!("o"),
                json!("collection"),
                json!([]),
            ]],
            true,
        );
        assert_eq!(downgraded["note"], SAMPLE_NEEDS_QUERY_READ);
    }

    /// `omitted` and `hint` name the collection even when no entry is left.
    #[test]
    fn a_collection_only_named_is_marked_as_data() {
        let rows = vec![vec![json!("app"), json!("orders"), json!("view")]];
        let cap = Some(MaxBytes::try_from(2).expect("valid cap"));
        let cut = render(Detail::Names, &result(rows), false, cap, None).expect("renders");
        let cut: Value = serde_json::from_str(&cut.text).expect("JSON");
        assert_eq!(cut["collections"], json!([]));
        assert_eq!(cut["omitted"], json!(["orders"]));
        assert_eq!(cut["data_notice"], DATA_NOTICE);
        let missed = rendered(Detail::Names, Vec::new(), false);
        assert!(missed.get("data_notice").is_none(), "{missed}");
    }

    /// `schema` means nothing here, and a `search` past the scan's cap finds
    /// nothing at the detail that was cut.
    #[test]
    fn a_scan_cut_leads_to_a_call_that_reaches_the_rest() {
        let cut = |detail| {
            let result = ExecResult {
                truncated: true,
                ..result(Vec::new())
            };
            let listing = render(detail, &result, false, None, Some("a miss".into()));
            let listing: Value = serde_json::from_str(&listing.expect("renders").text).unwrap();
            assert_eq!(listing["truncated"], true);
            listing["hint"].as_str().expect("hint").to_owned()
        };
        let full = cut(Detail::Full);
        assert!(full.contains("`search` at `detail`: \"names\""), "{full}");
        for hint in [&full, &cut(Detail::Columns), &cut(Detail::Names)] {
            assert!(hint.contains("`table`"), "{hint}");
            assert!(!hint.contains("`schema`"), "{hint}");
        }
        assert!(!cut(Detail::Names).contains("`search`"));
    }

    #[test]
    fn an_unexpected_row_shape_is_an_error() {
        let rows = vec![vec![json!("app"), json!("orders"), json!("collection")]];
        assert!(render(Detail::Columns, &result(rows), false, None, None).is_err());
        let rows = vec![vec![json!("app"), json!(1), json!("view"), json!([])]];
        assert!(render(Detail::Columns, &result(rows), false, None, None).is_err());
        let rows = vec![vec![json!("app"), json!("o"), json!("view"), json!([])]];
        assert!(render(Detail::Full, &result(rows), false, None, None).is_err());
    }
}
