//! `constraint_profiles:` — named constraint sets a grant references with
//! `profile: <name>`, folded into the grant when the config is parsed.

use std::collections::BTreeMap;

use super::super::shown::Name;
use super::{Constraints, Grant, Subject};

/// `constraint_profiles:` as written: name → constraints.
pub type ConstraintProfiles = BTreeMap<String, Constraints>;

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
    use crate::config::schema::{Action, ReasonPattern};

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
        let pattern = |source| ReasonPattern::parse(source).unwrap();
        let profiles = ConstraintProfiles::from([(
            "strict".to_string(),
            Constraints {
                require_reason: true,
                row_limit: Some(100),
                reason_patterns: [pattern("TICKET-")].into_iter().collect(),
                statement_timeout_ms: Some(5_000),
            },
        )]);
        let merged = folded(
            &profiles,
            Some("strict"),
            Constraints {
                row_limit: Some(10),
                statement_timeout_ms: Some(60_000),
                reason_patterns: [pattern("approved$")].into_iter().collect(),
                ..Constraints::default()
            },
        );
        assert_eq!(
            merged.unwrap(),
            Constraints {
                require_reason: true,
                row_limit: Some(10),
                statement_timeout_ms: Some(5_000),
                reason_patterns: [pattern("approved$"), pattern("TICKET-")].into_iter().collect(),
            }
        );
        assert_eq!(folded(&profiles, Some("strict"), Constraints::default()).unwrap(), profiles["strict"]);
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
