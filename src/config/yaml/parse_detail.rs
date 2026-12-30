//! What a parse error may say beyond its position.
//!
//! The parser's own message can quote the file (``unknown variant `hunter2`,
//! expected …``), and this file is mostly credentials. So no text of it is
//! copied: only the fields the parser types as `&'static str` are read, which
//! a value from the file can never be, and everything else is worded here.

use serde_saphyr::Error;

use crate::config::schema::{EXPIRY_FORMAT, REASON_PATTERN_INVALID};
use crate::config::secret::SecretError;

/// Appended to `invalid configuration`; empty when nothing safe is known.
pub(super) fn parse_detail(error: &Error) -> String {
    match innermost(error) {
        Error::SerdeUnknownVariant { expected, .. } => unknown("value", expected),
        Error::SerdeUnknownField { expected, .. } => unknown("key", expected),
        Error::SerdeMissingField { field, .. } => format!(" (`{field}` is required here)"),
        Error::InvalidScalar { ty, .. } => format!(" (not a valid {ty})"),
        Error::SerdeInvalidType { .. } | Error::SerdeInvalidValue { .. } => {
            " (a value of the wrong type or out of range)".to_string()
        }
        Error::DuplicateMappingKey { .. } => " (this key is already set above)".to_string(),
        Error::MultipleDocuments { .. } => " (more than one YAML document)".to_string(),
        Error::Message { msg, .. } => our_message(msg),
        _ => String::new(),
    }
}

/// The error of the value itself: one read through an alias (`*name`) comes
/// wrapped in where the alias and its anchor stand.
fn innermost(mut error: &Error) -> &Error {
    while let Error::AliasError { error: inner, .. } | Error::WithSnippet { error: inner, .. } =
        error
    {
        error = inner;
    }
    error
}

/// A refusal the schema worded itself. Matched whole against ours, and ours is
/// what is printed: any other message could hold a value.
fn our_message(message: &str) -> String {
    [
        SecretError::Malformed.to_string(),
        EXPIRY_FORMAT.to_string(),
        REASON_PATTERN_INVALID.to_string(),
    ]
    .into_iter()
    .find(|ours| ours == message)
    .map(|ours| format!(" ({ours})"))
    .unwrap_or_default()
}

/// A key or an enum value this build has no field or variant for. A typo, or
/// a config rolled out before the image that understands it: the second ends
/// in a crash loop that reads like the first unless the version is named.
fn unknown(what: &str, expected: &[&'static str]) -> String {
    format!(
        " (expected one of {}): gateway {} does not know this {what}; if the config was \
         written for a newer version, roll out that image first",
        expected.join(", "),
        env!("CARGO_PKG_VERSION"),
    )
}
