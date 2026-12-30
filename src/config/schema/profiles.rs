//! `constraint_profiles:` — named constraint sets a grant references with
//! `profile: <name>`, folded into the grant when the config is parsed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Deserializer, de};

use super::super::shown::Name;
use super::{Constraints, Grant, Subject};

/// `constraint_profiles:` as written: name → constraints.
pub type ConstraintProfiles = BTreeMap<String, Constraints>;

pub(crate) fn deserialize_yaml_profiles<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<ConstraintProfiles, D::Error> {
    BTreeMap::<String, YamlConstraints>::deserialize(de).map(|profiles| {
        profiles
            .into_iter()
            .map(|(name, profile)| (name, profile.into()))
            .collect()
    })
}

pub(super) fn deserialize_yaml_constraints<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<Constraints, D::Error> {
    YamlConstraints::deserialize(de).map(Into::into)
}

/// Only YAML grants and profiles use this closed shape. Dynamic grants decode
/// `Constraints` directly and therefore reject both pattern keys.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct YamlConstraints {
    #[serde(default)]
    require_reason: bool,
    row_limit: Option<u32>,
    statement_timeout_ms: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_reason_pattern")]
    reason_pattern: ReasonPatterns,
}

impl From<YamlConstraints> for Constraints {
    fn from(yaml: YamlConstraints) -> Self {
        Self {
            require_reason: yaml.require_reason,
            row_limit: yaml.row_limit,
            statement_timeout_ms: yaml.statement_timeout_ms,
            reason_patterns: yaml.reason_pattern,
        }
    }
}

/// A canonical conjunction. Cloning shares the set and the compiled regexes.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ReasonPatterns(Arc<BTreeSet<ReasonPattern>>);

impl std::fmt::Debug for ReasonPatterns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReasonPatterns")
            .field("count", &self.0.len())
            .finish()
    }
}

impl ReasonPatterns {
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn sources(&self) -> impl ExactSizeIterator<Item = &str> {
        self.0.iter().map(|pattern| pattern.0.as_str())
    }

    pub(crate) fn matches(&self, reason: &str) -> bool {
        self.0.iter().all(|pattern| pattern.0.is_match(reason))
    }

    pub(crate) fn union(&self, other: &Self) -> Self {
        if other.0.is_empty() || Arc::ptr_eq(&self.0, &other.0) {
            return self.clone();
        }
        if self.0.is_empty() {
            return other.clone();
        }
        Self::union_all([self, other])
    }

    pub(crate) fn union_all<'a>(sets: impl IntoIterator<Item = &'a Self>) -> Self {
        let mut patterns = BTreeMap::new();
        for set in sets {
            for pattern in set.0.iter() {
                patterns
                    .entry(pattern.0.as_str())
                    .or_insert_with(|| pattern.clone());
            }
        }
        Self(Arc::new(patterns.into_values().collect()))
    }

    #[cfg(test)]
    pub(crate) fn from_sources(sources: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        Self(Arc::new(
            sources
                .into_iter()
                .map(|source| ReasonPattern::compile(source.as_ref()).expect("valid test pattern"))
                .collect(),
        ))
    }
}

#[derive(Clone)]
struct ReasonPattern(Arc<Regex>);

impl PartialEq for ReasonPattern {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for ReasonPattern {}

impl PartialOrd for ReasonPattern {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReasonPattern {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        #[cfg(test)]
        tests::COMPARISONS.with(|count| count.set(count.get() + 1));
        self.0.as_str().cmp(other.0.as_str())
    }
}

pub(crate) const REASON_PATTERN_FORMAT: &str =
    "`reason_pattern` must be a nonblank Rust regex of at most 256 bytes within the compile limit";

impl ReasonPattern {
    fn compile(source: &str) -> Result<Self, &'static str> {
        if source.len() > 256 || source.trim().is_empty() {
            return Err(REASON_PATTERN_FORMAT);
        }
        RegexBuilder::new(source)
            .size_limit(256 * 1024)
            .dfa_size_limit(64 * 1024)
            .build()
            .map(|regex| Self(Arc::new(regex)))
            .map_err(|_| REASON_PATTERN_FORMAT)
    }
}

fn deserialize_reason_pattern<'de, D: Deserializer<'de>>(
    de: D,
) -> Result<ReasonPatterns, D::Error> {
    // The YAML parser coerces plain scalars when asked for a String directly.
    let serde_json::Value::String(source) = serde_json::Value::deserialize(de)? else {
        return Err(de::Error::custom(REASON_PATTERN_FORMAT));
    };
    let pattern = ReasonPattern::compile(&source).map_err(de::Error::custom)?;
    Ok(ReasonPatterns(Arc::new(BTreeSet::from([pattern]))))
}

/// Fold the grant's `profile:` into its `constraints` with the authz merge,
/// so the most restrictive of the profile and the grant's own values wins —
/// a profile can tighten a grant, never loosen it. Evaluation then sees only
/// plain constraints. An unknown profile name is a boot error.
pub fn apply_constraint_profile(
    profiles: &ConstraintProfiles,
    subject: &Subject,
    grant: &mut Grant,
) -> Result<(), String> {
    let Some(name) = &grant.profile else {
        return Ok(());
    };
    let profile = profiles.get(name).ok_or_else(|| {
        format!(
            "permission {subject} grant on {} names unknown constraint profile {}; \
             declare it under `constraint_profiles:`",
            grant.target(),
            Name(name)
        )
    })?;
    grant.constraints = crate::authz::merge(profile, &grant.constraints);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::Action;

    thread_local! {
        pub(super) static COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn decision_accumulates_patterns_without_quadratic_copying() {
        let grants: Vec<_> = (0..128)
            .map(|n| {
                Grant::new(
                    "s",
                    "d",
                    Action::QueryRead,
                    Constraints {
                        reason_patterns: ReasonPatterns::from_sources([format!("^{n:03}$")]),
                        ..Constraints::default()
                    },
                )
            })
            .collect();
        COMPARISONS.with(|count| count.set(0));
        let decision =
            crate::authz::decide(grants.iter().map(|grant| crate::authz::MatchedGrant {
                source: crate::authz::GrantSource::Db(0),
                grant,
            }));
        let crate::authz::Decision::Allow { constraints } = decision else {
            panic!("allowed")
        };
        assert_eq!(constraints.reason_patterns.sources().len(), 128);
        COMPARISONS.with(|count| assert!(count.get() < 4096, "{} comparisons", count.get()));
    }

    #[test]
    fn reason_pattern_requires_a_yaml_string_at_the_grant() {
        let yaml = |value| {
            format!(
                "servers: []
permissions:
  - group: g
    grants:
      - server: '*'
        database: '*'
        action: query_read
        constraints:
          reason_pattern: {value}
"
            )
        };
        let path = std::path::Path::new("policy.yaml");
        for scalar in ["17", "true"] {
            let error = crate::config::ConfigFile::check_text(&yaml(scalar), path)
                .expect_err("a non-string reason_pattern must stop boot")
                .to_string();
            assert!(error.starts_with("policy.yaml:9:"), "{error}");
            assert!(error.contains("reason_pattern"), "{error}");
        }
        for (value, source) in [("'17'", "17"), ("'true'", "true"), ("^INC-", "^INC-")] {
            let config = crate::config::ConfigFile::from_yaml_str(&yaml(value))
                .expect("a YAML string is a valid regex");
            let patterns = &config.permissions[0].grants[0].constraints.reason_patterns;
            assert_eq!(patterns.sources().collect::<Vec<_>>(), [source]);
        }
    }

    fn folded(
        profiles: &ConstraintProfiles,
        profile: Option<&str>,
        constraints: Constraints,
    ) -> Result<Constraints, String> {
        let mut grant = Grant::new("s", "*", Action::QueryRead, constraints);
        grant.profile = profile.map(str::to_string);
        apply_constraint_profile(profiles, &Subject::Group("g".into()), &mut grant)?;
        Ok(grant.constraints)
    }

    #[test]
    fn profile_merges_most_restrictive_with_inline_values() {
        let profiles = ConstraintProfiles::from([(
            "strict".to_string(),
            Constraints {
                require_reason: true,
                row_limit: Some(100),
                statement_timeout_ms: Some(5_000),
                reason_patterns: ReasonPatterns::from_sources(["^INC-"]),
            },
        )]);
        let merged = folded(
            &profiles,
            Some("strict"),
            Constraints {
                row_limit: Some(10),
                statement_timeout_ms: Some(60_000),
                reason_patterns: ReasonPatterns::from_sources(["approved$"]),
                ..Constraints::default()
            },
        );
        assert_eq!(
            merged.unwrap(),
            Constraints {
                require_reason: true,
                row_limit: Some(10),
                statement_timeout_ms: Some(5_000),
                reason_patterns: ReasonPatterns::from_sources(["^INC-", "approved$"]),
            }
        );
    }

    #[test]
    fn unknown_profile_is_rejected_and_no_profile_is_untouched() {
        let none = ConstraintProfiles::new();
        let err = folded(&none, Some("nope"), Constraints::default()).unwrap_err();
        assert!(err.contains("unknown constraint profile `nope`"), "{err}");
        let plain = folded(&none, None, Constraints::default());
        assert_eq!(plain.unwrap(), Constraints::default());
    }
}
