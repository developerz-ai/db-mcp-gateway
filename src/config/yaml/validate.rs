//! Structural validation run on every parse, one function per YAML section,
//! sections in file order.

use std::collections::HashSet;

use chrono::Utc;

use crate::config::schema::{
    Grant, Permission, Server, StreamSinkConfig, Subject, SyslogTransportKind,
};
use crate::config::shown::Name;

use super::cluster::{validate_database_grant, validate_named_grant};
use super::faults::{Faults, Place};
use super::limits::validate_constraint_values;
use super::outline::Outline;
use super::service_accounts::validate_service_accounts;
use super::targets::validate_servers;
use super::validate_profiles::validate_except;
use super::write_tier::validate_write_grant;
use super::{
    AdminConfig, ConfigFile, ConfigFileError, PermissionsStoreBlock, PermissionsStoreDriver,
};

impl ConfigFile {
    /// Every failure in it, so an operator fixes a config in one pass instead
    /// of one boot per mistake. Each server, database, grant, account and sink
    /// is checked on its own and stops at its first failure.
    pub(super) fn faults(&self, outline: &Outline) -> Faults {
        let mut faults = Faults::default();
        self.admin.deprecations(&mut faults);
        faults.keep(
            Place::PermissionsStore,
            validate_permissions_store(self.permissions_store.as_ref(), &self.admin),
        );
        validate_servers(&self.servers, &mut faults);
        validate_permissions(&self.permissions, &self.servers, &mut faults);
        validate_service_accounts(
            &self.service_accounts,
            &self.permissions,
            &self.admin,
            &mut faults,
        );
        for (index, sink) in self.logging.stream.iter().enumerate() {
            faults.keep(Place::Sink(index), validate_stream_sink(index, sink));
            if matches!(sink, StreamSinkConfig::Stdout) {
                deprecate_ignored_keys(index, outline, &mut faults);
            }
        }
        self.check_literals(&mut faults);
        if let Some(digest) = &self.logging.result_digest {
            faults.keep(
                Place::ResultDigest,
                digest
                    .validate()
                    .map_err(|e| ConfigFileError::Invalid(e.into())),
            );
        }
        faults
    }
}

/// serde skips the other keys of a unit variant, `deny_unknown_fields` or not:
/// under `kind: stdout` left above a syslog `host:`, the receiver hears nothing.
fn deprecate_ignored_keys(index: usize, outline: &Outline, faults: &mut Faults) {
    let place = Place::Sink(index);
    for key in outline.keys(place).filter(|key| *key != "kind") {
        let what = format!(
            "logging.stream[{index}] is `kind: stdout`, which ignores {}; remove it, or \
             write the `kind` it belongs to",
            Name(key)
        );
        faults.deprecate(place, key, what);
    }
}

/// The admin API writes the store, so it needs one it can write: #59 wires
/// mysql for the resolver hot path only (the admin handlers use raw pg
/// `RETURNING` + `JSONB`), and a YAML-only install has no store at all. Boot
/// fails fast rather than running with a half-wired admin surface.
fn validate_permissions_store(
    store: Option<&PermissionsStoreBlock>,
    admin: &AdminConfig,
) -> Result<(), ConfigFileError> {
    let Some(store) = store else {
        return Ok(());
    };
    if !matches!(admin, AdminConfig::Enabled { .. }) {
        return Ok(());
    }
    match store.driver {
        PermissionsStoreDriver::Pg => Ok(()),
        PermissionsStoreDriver::Mysql => Err(ConfigFileError::Invalid(
            "permissions_store.driver = mysql is not supported with admin.enabled = true. \
             #59 wires mysql for the resolver hot path only; full admin parity is tracked \
             in a future issue. Either set admin.enabled = false or use driver = pg."
                .to_string(),
        )),
        PermissionsStoreDriver::YamlOnly => Err(ConfigFileError::Invalid(
            "permissions_store.driver = none (YAML-only) is not supported with \
             admin.enabled = true: the admin API edits the permissions store, which a \
             YAML-only install does not have. Set admin.enabled = false or use driver = pg."
                .to_string(),
        )),
    }
}

fn validate_permissions(permissions: &[Permission], servers: &[Server], faults: &mut Faults) {
    let now = Utc::now();
    let mut subjects: HashSet<&Subject> = HashSet::new();
    for (index, permission) in permissions.iter().enumerate() {
        let duplicate = !subjects.insert(&permission.subject);
        faults.keep(
            Place::Permission(index),
            validate_subject(&permission.subject, duplicate),
        );
        for (at, grant) in permission.grants.iter().enumerate() {
            // An expired grant decides nothing, so what it points at may be gone.
            let servers = grant.is_live_at(now).then_some(servers);
            faults.keep(
                Place::Grant(index, at),
                validate_grant(&permission.subject, grant, servers),
            );
        }
    }
}

/// A blank group would silently grant its block to any identity carrying a
/// blank group claim, and a blank `user:` matches nobody (an SSO `sub` is
/// never empty). Two blocks for one subject would split what an operator reads
/// as one grant set.
fn validate_subject(subject: &Subject, duplicate: bool) -> Result<(), ConfigFileError> {
    if subject.name().is_empty() {
        return Err(ConfigFileError::Invalid(match subject {
            Subject::Group(_) => "permission group name must be non-empty".to_string(),
            Subject::User(_) => "permission `user:` subject must be non-empty".to_string(),
        }));
    }
    if duplicate {
        return Err(ConfigFileError::Invalid(format!(
            "duplicate permission {subject}"
        )));
    }
    Ok(())
}

/// `servers` is `None` for a grant whose target need not exist: how it is
/// written is checked, and not what it points at.
fn validate_grant(
    subject: &Subject,
    grant: &Grant,
    servers: Option<&[Server]>,
) -> Result<(), ConfigFileError> {
    if grant.action.is_named_only() {
        validate_named_grant(subject, grant, servers)?;
    } else {
        let declared = servers.unwrap_or_default();
        validate_database_grant(subject, grant, declared)?;
        validate_grant_target(subject, grant, servers)?;
        // On `*`, all that is asked of `except:` is that its databases exist.
        if servers.is_some() || grant.database != "*" {
            validate_except(subject, grant, declared)?;
        }
        validate_write_grant(subject, grant, declared)?;
    }
    validate_constraint_values(subject, grant)
}

/// `server` and `database` each name something declared, or are the `*`
/// wildcard. Blank is refused first: the checks below would report it as an
/// unknown server ``.
fn validate_grant_target(
    subject: &Subject,
    grant: &Grant,
    servers: Option<&[Server]>,
) -> Result<(), ConfigFileError> {
    for (field, value) in [("server", &grant.server), ("database", &grant.database)] {
        if value.trim().is_empty() {
            return Err(ConfigFileError::Invalid(format!(
                "permission {subject} has a grant with an empty `{field}`"
            )));
        }
    }
    let Some(servers) = servers else {
        return Ok(());
    };
    if grant.server != "*" && !servers.iter().any(|s| s.name == grant.server) {
        return Err(ConfigFileError::Invalid(format!(
            "permission {subject} grants on unknown server {}",
            Name(&grant.server)
        )));
    }
    // A wildcard server still needs the database to exist somewhere: a typo
    // would otherwise surface only as calls that are refused.
    let declared = grant.database == "*"
        || servers
            .iter()
            .filter(|s| grant.server == "*" || grant.server == s.name)
            .any(|s| s.databases.iter().any(|d| d.name == grant.database));
    if !declared {
        return Err(ConfigFileError::Invalid(format!(
            "permission {subject} grants on unknown database {} of server {}",
            Name(&grant.database),
            Name(&grant.server)
        )));
    }
    Ok(())
}

/// Stream sinks that touch the network need per-variant boot validation so a
/// typo/omission fails at startup rather than as a silent drop inside the
/// detached delivery task. `stdout` is a local `tracing` emission with no
/// config surface, so nothing to validate for it.
///
/// Failures land as typed variants (`SyslogSinkBlankHost`,
/// `SyslogSinkZeroPort`) rather than free-text `Invalid`, so callers can
/// distinguish "blank host" from "port 0" without parsing text.
fn validate_stream_sink(index: usize, sink: &StreamSinkConfig) -> Result<(), ConfigFileError> {
    let StreamSinkConfig::Syslog {
        host,
        port,
        transport,
        ca_file,
    } = sink
    else {
        return Ok(());
    };
    if host.trim().is_empty() {
        return Err(ConfigFileError::SyslogSinkBlankHost { index });
    }
    if *port == 0 {
        return Err(ConfigFileError::SyslogSinkZeroPort { index });
    }
    match (transport, ca_file) {
        (SyslogTransportKind::Tls, None) => {
            Err(ConfigFileError::SyslogSinkTlsNeedsCaFile { index })
        }
        (SyslogTransportKind::Udp | SyslogTransportKind::Tcp, Some(_)) => {
            Err(ConfigFileError::SyslogSinkCaFileWithoutTls { index })
        }
        _ => Ok(()),
    }
}
