//! Holding a schema listing to a size an agent can use. A column costs about
//! 65 bytes of JSON, so a large schema at `columns` runs to megabytes: past
//! any context window, and cut by the client where nobody can tell what went
//! missing. Here whole entries go, last first, are still named, and the hint
//! is the next call to make.

use serde::Serialize;
use serde_json::{Map, Value};

use super::super::tabular::caps::{MaxBytes, json_len};

/// Cap on the listed entries' JSON without a caller's `max_bytes`: some 4,000
/// columns. Far above what is comfortable to read ([`LARGE_BYTES`]) on
/// purpose: a listing that was always answered whole stays whole until it is
/// of no use to anybody.
const DEFAULT_MAX_BYTES: usize = 256 * 1024;
/// A whole listing past this gets a hint to ask for less: clients move a
/// result over 50,000 characters out of the conversation.
const LARGE_BYTES: usize = 48_000;
/// Entries past the cap still named.
const MAX_OMITTED_NAMES: usize = 500;

/// One table or collection of a listing, as a call names it.
pub(super) trait Listed {
    /// `None` on an engine without schemas.
    fn schema(&self) -> Option<&str>;
    fn name(&self) -> &str;
}

/// What a listing says about what it leaves out.
#[derive(Debug, Default, Serialize)]
pub(super) struct Completeness {
    /// A cap cut the listing: entries past the cut are missing.
    pub truncated: bool,
    /// The next call, when there is a better one than reading on. [`fit`]
    /// leaves an empty listing's to `miss`, which knows what was asked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    /// Names of the entries the size cap dropped, at most
    /// [`MAX_OMITTED_NAMES`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub omitted: Vec<String>,
}

/// Keep the leading `entries` whose JSON array fits the cap. `scan_cut`: the
/// catalog read stopped at its own row cap before this one, and how to reach
/// what it left. That is in no list and no count here, so nothing said beside
/// it may promise the rest.
pub(super) fn fit<T: Serialize + Listed>(
    entries: &mut Vec<T>,
    max_bytes: Option<MaxBytes>,
    scan_cut: Option<&'static str>,
) -> Completeness {
    let cap = max_bytes.map_or(DEFAULT_MAX_BYTES, MaxBytes::get);
    // `[` and `]`, then each entry and its comma but the last.
    let mut whole: usize = 1;
    let mut keep = 0;
    for entry in entries.iter() {
        whole = whole.saturating_add(json_len(entry)).saturating_add(1);
        if whole <= cap {
            keep += 1;
        }
    }
    let dropped = entries.split_off(keep);
    let hint = match after_cut(&dropped, keep, cap, scan_cut.ok_or(whole)) {
        Some(hint) => Some(hint),
        None if scan_cut.is_some() => scan_cut.map(str::to_owned),
        // A lone entry cannot be narrowed further.
        None if max_bytes.is_none() && whole > LARGE_BYTES && keep > 1 => Some(format!(
            "complete, but {whole} bytes: call with `table`, or a `search` that matches fewer \
             names, to get only what you need"
        )),
        None => None,
    };
    Completeness {
        truncated: scan_cut.is_some() || !dropped.is_empty(),
        hint,
        omitted: dropped
            .iter()
            .take(MAX_OMITTED_NAMES)
            .map(qualified_name)
            .collect(),
    }
}

/// How to get at what the size cap dropped, if it did. `rest`: how to reach
/// what the scan left, or, when it left nothing, the size that returns
/// everything.
fn after_cut<T: Serialize + Listed>(
    dropped: &[T],
    kept: usize,
    cap: usize,
    rest: Result<&'static str, usize>,
) -> Option<String> {
    let first = dropped.first()?;
    let count = dropped.len();
    let alone = count + kept == 1 && rest.is_err();
    let next = next_call(first, alone, cap);
    let which = if count > 1 {
        " for the first of them"
    } else {
        ""
    };
    let rest = match rest {
        Ok(scan_cut) => format!("; {scan_cut}"),
        Err(_) if alone => String::new(),
        Err(bytes) => format!(", or with `max_bytes`: {bytes} for everything"),
    };
    let named = if count > MAX_OMITTED_NAMES {
        format!("the first {MAX_OMITTED_NAMES} of them in `omitted`")
    } else {
        "see `omitted`".to_owned()
    };
    Some(format!(
        "{count} left out for size, {named}: call again with {next} added{which}{rest}"
    ))
}

/// The arguments that describe `entry`, which the size cap dropped. `alone`:
/// the call was for this entry only, so naming it again would be the same
/// call. The cap is raised when the entry by itself is past it.
fn next_call<T: Serialize + Listed>(entry: &T, alone: bool, cap: usize) -> Value {
    let mut arguments = Map::new();
    if !alone {
        if let Some(schema) = entry.schema() {
            arguments.insert("schema".to_owned(), schema.into());
        }
        arguments.insert("table".to_owned(), entry.name().into());
    }
    let needs = json_len(entry).saturating_add(2);
    if needs > cap {
        arguments.insert("max_bytes".to_owned(), needs.into());
    }
    Value::Object(arguments)
}

fn qualified_name(entry: &impl Listed) -> String {
    match entry.schema() {
        Some(schema) => format!("{schema}.{}", entry.name()),
        None => entry.name().to_owned(),
    }
}

#[cfg(test)]
#[path = "size_tests.rs"]
mod tests;
