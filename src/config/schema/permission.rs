//! `permissions:` — who (a group or one user) holds which grants.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, de};

use super::super::shown::Name;
use super::profiles::deserialize_yaml_constraints;
use super::{Action, Constraints, GrantScope};

/// Who a `permissions:` block applies to. YAML names exactly one of `group:`
/// (an IdP group claim) or `user:` (one SSO subject).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    Group(String),
    /// Matches an SSO session whose `sub` equals this value — never a
    /// service identity, whose authority is exactly its one group (spec 14).
    User(String),
}

impl Subject {
    pub fn name(&self) -> &str {
        match self {
            Self::Group(name) | Self::User(name) => name,
        }
    }

    /// Strip stray YAML whitespace: both are compared to IdP claims verbatim.
    pub fn trim(&mut self) {
        let (Self::Group(name) | Self::User(name)) = self;
        *name = name.trim().to_string();
    }
}

/// `group `ops`` / `user `sub-1`` — the noun boot errors name a block by.
/// One that looks like a credential is held back ([`Name`]).
impl fmt::Display for Subject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Group(name) => write!(f, "group {}", Name(name)),
            Self::User(name) => write!(f, "user {}", Name(name)),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "PermissionSpec")]
pub struct Permission {
    pub subject: Subject,
    pub grants: Vec<Grant>,
}

impl Permission {
    /// The group a group block names; `None` for a `user:` block.
    pub fn group(&self) -> Option<&str> {
        match &self.subject {
            Subject::Group(name) => Some(name),
            Subject::User(_) => None,
        }
    }
}

/// The block as written: `group:` and `user:` are both optional here so the
/// exactly-one rule can produce its own error. `RawConfigFile` converts these
/// itself, because a parse error drops its message (it could quote the file).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PermissionSpec {
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    grants: Vec<Grant>,
}

impl TryFrom<PermissionSpec> for Permission {
    type Error = String;

    fn try_from(spec: PermissionSpec) -> Result<Self, String> {
        let subject = match (spec.group, spec.user) {
            (Some(group), None) => Subject::Group(group),
            (None, Some(user)) => Subject::User(user),
            _ => {
                return Err(
                    "a permissions entry names exactly one of `group:` or `user:`".to_string(),
                );
            }
        };
        Ok(Self {
            subject,
            grants: spec.grants,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub server: String,
    /// Absent on a cluster grant, whose `scope:` says how far it reaches;
    /// boot rejects a database grant without one.
    #[serde(default)]
    pub database: String,
    pub action: Action,
    /// Per-grant constraints layered on top of the action. Optional in YAML;
    /// `authz::evaluate` merges these most-restrictively across all matching
    /// grants (spec 06 §Evaluation). A `profile:` is folded in at parse time.
    #[serde(default, deserialize_with = "deserialize_yaml_constraints")]
    pub constraints: Constraints,
    /// Databases a `database: "*"` grant does not cover. Boot rejects it on
    /// a grant naming one database.
    #[serde(default)]
    pub except: Vec<String>,
    /// A `constraint_profiles:` entry merged (most restrictive) into
    /// `constraints` when the config is parsed; kept for display.
    #[serde(default)]
    pub profile: Option<String>,
    /// How far a `cluster_read`, `cluster_act` or `mint` grant reaches.
    /// Required there, refused on every other action (boot-checked).
    #[serde(default)]
    pub scope: Option<GrantScope>,
    /// From this instant on evaluation ignores the grant; absent, it never
    /// expires. Judged at every call, so it ends without a reload. DB grants
    /// carry it in `permissions_grants.expires_at`.
    #[serde(default, deserialize_with = "expiry")]
    pub expires_at: Option<DateTime<Utc>>,
}

/// What a wrong `expires_at` is told. A constant, so a parse error may print
/// it (`yaml::parse_detail`).
pub(crate) const EXPIRY_FORMAT: &str =
    "`expires_at` must be an RFC 3339 time with an offset, such as 2030-01-31T18:00:00Z";

/// A time without an offset is refused, not guessed at: read as UTC it could
/// leave a grant live for hours past what was meant. So is a key with nothing
/// after it, which as "absent" would leave it live for good.
fn expiry<'de, D: Deserializer<'de>>(de: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    let at = Option::<String>::deserialize(de)?.unwrap_or_default();
    DateTime::parse_from_rfc3339(&at)
        .map(|at| Some(at.with_timezone(&Utc)))
        .map_err(|_| de::Error::custom(EXPIRY_FORMAT))
}

impl Grant {
    /// What the grant is on, for an operator: "`prod`/`app`", or "`prod`
    /// (namespaces `web`, `api`)" for a cluster grant.
    pub fn target(&self) -> String {
        let server = Name(&self.server);
        match &self.scope {
            None => format!("{server}/{}", Name(&self.database)),
            Some(GrantScope::ClusterWide) => format!("{server} (cluster wide)"),
            Some(GrantScope::Namespaces(names)) => {
                let names: Vec<String> = names.iter().map(|ns| Name(ns).to_string()).collect();
                format!("{server} (namespaces {})", names.join(", "))
            }
        }
    }

    /// A non-expiring grant with no `except:` and no profile.
    pub fn new(server: &str, database: &str, action: Action, constraints: Constraints) -> Self {
        Self {
            server: server.to_string(),
            database: database.to_string(),
            action,
            constraints,
            except: Vec::new(),
            profile: None,
            scope: None,
            expires_at: None,
        }
    }

    /// Whether the grant's database pattern covers `database` — the literal
    /// name, or `*` minus its `except:` list.
    pub fn covers_database(&self, database: &str) -> bool {
        if self.database == "*" {
            return !self.except.iter().any(|e| e == database);
        }
        self.database == database
    }

    /// Not yet expired at `now`. The instant `expires_at` itself is expired.
    pub fn is_live_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_none_or(|at| now < at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> Result<Permission, serde_saphyr::Error> {
        serde_saphyr::from_str_with_options(yaml, crate::config::yaml::non_leaking_options())
    }

    #[test]
    fn group_and_user_blocks_parse_and_both_or_neither_is_rejected() {
        let group = parse("group: ops\ngrants: []\n").unwrap();
        assert_eq!(group.subject, Subject::Group("ops".into()));
        assert_eq!(group.group(), Some("ops"));
        let user = parse("user: sub-1\n").unwrap();
        assert_eq!(user.subject, Subject::User("sub-1".into()));
        assert_eq!(user.group(), None);
        for bad in ["grants: []\n", "group: a\nuser: b\n"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert!(parse("group: a\ngrups: []\n").is_err(), "typo guard kept");
    }

    #[test]
    fn except_covers_everything_but_the_listed_databases() {
        let mut grant = Grant::new("s", "*", Action::QueryRead, Constraints::default());
        grant.except = vec!["secrets".into()];
        assert!(grant.covers_database("app"));
        assert!(!grant.covers_database("secrets"));
        let named = Grant::new("s", "app", Action::QueryRead, Constraints::default());
        assert!(named.covers_database("app") && !named.covers_database("other"));
    }

    #[test]
    fn expires_at_needs_a_time_with_an_offset() {
        let grant = |at: &str| {
            let block = format!(
                "group: g\ngrants:\n  - {{ server: s, database: d, action: query_read{at} }}\n"
            );
            parse(&block).map(|block| block.grants[0].expires_at)
        };
        assert_eq!(grant("").unwrap(), None);
        let utc = grant(", expires_at: 2030-01-31T18:00:00Z").unwrap();
        assert!(utc.is_some());
        assert_eq!(
            grant(", expires_at: \"2030-01-31T20:00:00+02:00\"").unwrap(),
            utc
        );
        for bad in [
            "2030-01-31T18:00:00",
            "2030-01-31 18:00:00",
            "2030-01-31",
            "2030-02-30T18:00:00Z",
            "1895853600",
            "never",
            "\"\"",
            "~",
            "",
        ] {
            assert!(grant(&format!(", expires_at: {bad}")).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn expiry_boundary_is_exclusive() {
        let now = Utc::now();
        let mut grant = Grant::new("s", "*", Action::QueryRead, Constraints::default());
        assert!(grant.is_live_at(now));
        grant.expires_at = Some(now);
        assert!(!grant.is_live_at(now), "expires_at itself is expired");
        assert!(grant.is_live_at(now - chrono::Duration::microseconds(1)));
    }
}
