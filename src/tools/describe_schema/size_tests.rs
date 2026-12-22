use serde_json::json;

use super::*;

#[derive(Debug, Serialize)]
struct Entry(String);

impl Listed for Entry {
    fn schema(&self) -> Option<&str> {
        Some("public")
    }

    fn name(&self) -> &str {
        &self.0
    }
}

fn entries(count: usize) -> Vec<Entry> {
    (0..count).map(|n| Entry(format!("t{n:04}"))).collect()
}

const SCAN_CUT: &str = "some tables are not named here";

fn cap(bytes: usize) -> Option<MaxBytes> {
    let bytes = u32::try_from(bytes).expect("fits");
    Some(MaxBytes::try_from(bytes).expect("valid cap"))
}

#[test]
fn a_listing_under_the_cap_is_whole_and_says_nothing_more() {
    // `["t0000","t0001"]` is 17 bytes.
    let mut listed = entries(2);
    let complete = fit(&mut listed, cap(17), None);
    assert_eq!(listed.len(), 2);
    assert_eq!(
        serde_json::to_value(&complete).expect("serializes"),
        json!({ "truncated": false })
    );
}

/// The hint is a call that can be sent as it stands, and it works: the size
/// it names returns everything.
#[test]
fn entries_past_the_cap_are_dropped_whole_named_and_reachable() {
    let mut listed = entries(3);
    let cut = fit(&mut listed, cap(16), None);
    assert_eq!(listed.len(), 1);
    assert!(cut.truncated);
    assert_eq!(cut.omitted, ["public.t0001", "public.t0002"]);
    let hint = cut.hint.expect("hint");
    assert!(
        hint.contains(r#"{"schema":"public","table":"t0001"}"#),
        "{hint}"
    );
    assert!(hint.contains("`max_bytes`: 25"), "{hint}");
    assert!(
        hint.contains("2 left out for size, see `omitted`"),
        "{hint}"
    );
    let mut listed = entries(3);
    assert!(!fit(&mut listed, cap(25), None).truncated);
    assert_eq!(listed.len(), 3);
}

/// One table larger than the cap: asking for it by name is the call that was
/// just made, so the hint is the size alone.
#[test]
fn a_single_entry_past_the_cap_names_only_the_size_it_needs() {
    let mut listed = entries(1);
    let cut = fit(&mut listed, cap(2), None);
    assert!(listed.is_empty() && cut.truncated);
    let hint = cut.hint.expect("hint");
    assert!(
        hint.contains(r#"call again with {"max_bytes":9}"#),
        "{hint}"
    );
    assert!(!hint.contains(r#""table""#), "{hint}");
    assert!(!fit(&mut entries(1), cap(9), None).truncated);
}

/// The first dropped table does not fit by itself either: by name alone it
/// would be dropped again.
#[test]
fn a_dropped_entry_past_the_cap_is_asked_for_with_its_size() {
    let mut listed = entries(1);
    listed.push(Entry("a_much_longer_name".into()));
    let hint = fit(&mut listed, cap(10), None).hint.expect("hint");
    let next = r#"{"schema":"public","table":"a_much_longer_name","max_bytes":22}"#;
    assert!(hint.contains(next), "{hint}");
}

#[test]
fn the_default_cap_holds_and_the_names_are_bounded() {
    let mut listed = entries(60_000);
    let cut = fit(&mut listed, None, None);
    let kept = serde_json::to_string(&listed).expect("serializes");
    assert!(kept.len() <= DEFAULT_MAX_BYTES, "{}", kept.len());
    assert_eq!(cut.omitted.len(), MAX_OMITTED_NAMES);
    assert_eq!(cut.omitted[0], format!("public.t{:04}", listed.len()));
    let hint = cut.hint.expect("hint");
    assert!(
        hint.contains("the first 500 of them in `omitted`"),
        "{hint}"
    );
}

/// Tables past the scan are in neither the list nor the count, so nothing
/// may be said to return everything.
#[test]
fn a_scan_cut_past_the_size_cap_promises_nothing() {
    let cut = fit(&mut entries(60_000), None, Some(SCAN_CUT));
    assert!(cut.truncated && !cut.omitted.is_empty());
    let hint = cut.hint.expect("hint");
    assert!(!hint.contains("everything"), "{hint}");
    assert!(hint.contains(SCAN_CUT), "{hint}");
    assert!(hint.contains(r#"{"schema":"public","table":"#), "{hint}");
}

#[test]
fn a_large_listing_is_whole_and_says_how_to_ask_for_less() {
    let mut listed = entries(10_000);
    let whole = fit(&mut listed, None, None);
    assert_eq!(listed.len(), 10_000);
    assert!(!whole.truncated && whole.omitted.is_empty());
    assert!(whole.hint.is_some_and(|hint| hint.contains("complete")));
    // A caller that named a size knows what it asked for.
    assert_eq!(fit(&mut listed, cap(1_000_000), None).hint, None);
    // One table cannot be asked for in part.
    let mut one = vec![Entry("x".repeat(LARGE_BYTES))];
    assert_eq!(fit(&mut one, None, None).hint, None);
}

#[test]
fn a_catalog_cut_is_truncated_though_every_entry_fits() {
    let mut listed = entries(1);
    let cut = fit(&mut listed, None, Some(SCAN_CUT));
    assert!(cut.truncated && cut.omitted.is_empty());
    assert_eq!(cut.hint.as_deref(), Some(SCAN_CUT));
    // Even the one table left was partial, and dropped: not "no match".
    let cut = fit(&mut Vec::<Entry>::new(), None, Some(SCAN_CUT));
    assert!(cut.truncated);
    assert_eq!(cut.hint.as_deref(), Some(SCAN_CUT));
}

/// `miss` words that one: it knows what was asked.
#[test]
fn an_empty_listing_is_whole_and_left_to_the_caller() {
    let empty = fit(&mut Vec::<Entry>::new(), None, None);
    assert!(!empty.truncated && empty.hint.is_none());
}
