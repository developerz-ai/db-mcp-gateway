use std::{cmp::Ordering, fmt, sync::Arc};

use regex::{Regex, RegexBuilder};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::shown::looks_like_credential;

pub const REASON_PATTERN_MAX_BYTES: usize = 128;
const COMPILED_LIMIT: usize = 16 * 1024;
pub(crate) const REASON_PATTERN_INVALID: &str =
    "reason_pattern must be a nonblank valid regex of at most 128 UTF-8 bytes, within the compiled size limit and without credentials";

/// A validated Rust regex, shared by every decision that uses the same grant.
#[derive(Clone)]
pub struct ReasonPattern(Arc<Regex>);

impl ReasonPattern {
    pub fn parse(source: &str) -> Result<Self, &'static str> {
        if source.len() > REASON_PATTERN_MAX_BYTES
            || source.trim().is_empty()
            // PostgreSQL JSONB cannot represent a literal NUL. A regex escape
            // remains representable and may match NUL in the supplied reason.
            || source.contains('\0')
            || looks_like_credential(source)
        {
            return Err(REASON_PATTERN_INVALID);
        }
        RegexBuilder::new(source)
            .size_limit(COMPILED_LIMIT)
            .dfa_size_limit(0)
            .build()
            .map(|regex| Self(Arc::new(regex)))
            .map_err(|_| REASON_PATTERN_INVALID)
    }

    pub fn source(&self) -> &str {
        self.0.as_str()
    }

    pub fn is_match(&self, reason: &str) -> bool {
        self.0.is_match(reason)
    }

    // Include regex engine metadata, the source and the shared allocation.
    // The engine size limit alone is not an allocation measurement.
    pub(crate) const RETAINED_BYTES: usize = 8 * COMPILED_LIMIT;
}

impl fmt::Debug for ReasonPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReasonPattern(..)")
    }
}

impl PartialEq for ReasonPattern {
    fn eq(&self, other: &Self) -> bool {
        self.source() == other.source()
    }
}

impl Eq for ReasonPattern {}

impl PartialOrd for ReasonPattern {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReasonPattern {
    fn cmp(&self, other: &Self) -> Ordering {
        self.source().cmp(other.source())
    }
}

impl Serialize for ReasonPattern {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.source())
    }
}

impl<'de> Deserialize<'de> for ReasonPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Scalar;
        impl Visitor<'_> for Scalar {
            type Value = ReasonPattern;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a reason_pattern string")
            }

            fn visit_str<E: de::Error>(self, source: &str) -> Result<ReasonPattern, E> {
                ReasonPattern::parse(source).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(Scalar)
    }
}

/// Canonical conjunction by source, regardless of grant evaluation order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReasonPatterns(Vec<ReasonPattern>);

impl ReasonPatterns {
    pub fn as_slice(&self) -> &[ReasonPattern] {
        &self.0
    }

    pub(crate) fn union(&self, other: &Self) -> Self {
        if self.0.is_empty() {
            return other.clone();
        }
        if other.0.is_empty() {
            return self.clone();
        }
        self.0.iter().chain(&other.0).cloned().collect()
    }
}

impl FromIterator<ReasonPattern> for ReasonPatterns {
    fn from_iter<T: IntoIterator<Item = ReasonPattern>>(iter: T) -> Self {
        let mut patterns: Vec<_> = iter.into_iter().collect();
        patterns.sort_unstable();
        patterns.dedup();
        Self(patterns)
    }
}

impl<'de> Deserialize<'de> for ReasonPatterns {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ReasonPattern::deserialize(deserializer).map(|pattern| Self(vec![pattern]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_patterns_report_only_the_fixed_message() {
        for invalid in [
            String::new(),
            "  ".into(),
            "[private-marker".into(),
            "é".repeat(65),
            "(?:ab){1000000}".into(),
            "x\0".into(),
            "^dbmcp_svc_fixture".into(),
        ] {
            let json = serde_json::to_string(&invalid).unwrap();
            let error = serde_json::from_str::<ReasonPatterns>(&json).unwrap_err();
            assert!(error.to_string().starts_with(REASON_PATTERN_INVALID));
        }
        assert!(serde_json::from_str::<ReasonPatterns>(r#"["ticket"]"#).is_err());
    }

    #[test]
    fn matching_is_a_search_and_debug_does_not_print_source() {
        let pattern = ReasonPattern::parse("TASK-[0-9]+").unwrap();
        assert!(pattern.is_match("review TASK-42 before deploy"));
        assert!(!format!("{pattern:?}").contains("TASK"));
    }
}
