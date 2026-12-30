//! The YAML as written, converted once into [`ConfigFile`] at the parse edge,
//! so sections with cross-field rules (`admin:`) reach callers already typed.

use serde::Deserialize;

use crate::config::schema::{
    ConstraintProfiles, LoggingBlock, Permission, PermissionSpec, Server, ServerSpec,
    ServiceAccountSpec, apply_constraint_profile, deserialize_yaml_profiles,
};

use super::admin::AdminBlock;
use super::faults::{Faults, Place};
use super::{AdminConfig, ConfigFile, ConfigFileError, GatewayBlock, PermissionsStoreBlock};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawConfigFile {
    #[serde(default)]
    gateway: GatewayBlock,
    #[serde(default)]
    servers: Vec<ServerSpec>,
    #[serde(default)]
    permissions: Vec<PermissionSpec>,
    /// Named constraint sets grants reference by `profile:`; folded into the
    /// grants here, so `ConfigFile` carries only resolved constraints.
    #[serde(default, deserialize_with = "deserialize_yaml_profiles")]
    constraint_profiles: ConstraintProfiles,
    #[serde(default)]
    admin: Option<AdminBlock>,
    #[serde(default)]
    permissions_store: Option<PermissionsStoreBlock>,
    #[serde(default)]
    service_accounts: Vec<ServiceAccountSpec>,
    #[serde(default)]
    logging: LoggingBlock,
}

impl RawConfigFile {
    /// Items convert here rather than in serde: a parse error drops its
    /// message (it could quote the file), these keep it. Every item that does
    /// not convert is a fault of its own, so a mount missing under several
    /// servers is one abort, not one per boot. The checks across items need all
    /// of them, so they report in the abort after this one.
    pub(super) fn into_config(self) -> Result<ConfigFile, Faults> {
        let mut faults = Faults::default();
        let servers = convert(self.servers, Place::Server, Server::try_from, &mut faults);
        let permissions = permissions(self.permissions, &self.constraint_profiles, &mut faults);
        let service_accounts = convert(
            self.service_accounts,
            Place::ServiceAccount,
            ServiceAccountSpec::into_account,
            &mut faults,
        );
        let admin = faults.keep(Place::Admin, AdminConfig::from_block(self.admin));
        match admin {
            Some(admin) if faults.is_empty() => Ok(ConfigFile {
                gateway: self.gateway,
                servers,
                permissions_revision: ConfigFile::fingerprint_permissions(&permissions),
                permissions,
                admin,
                permissions_store: self.permissions_store,
                service_accounts,
                logging: self.logging,
            }),
            _ => Err(faults),
        }
    }
}

fn convert<S, T>(
    specs: Vec<S>,
    place: impl Fn(usize) -> Place,
    into: impl Fn(S) -> Result<T, String>,
    faults: &mut Faults,
) -> Vec<T> {
    specs
        .into_iter()
        .enumerate()
        .filter_map(|(index, spec)| {
            faults.keep(place(index), into(spec).map_err(ConfigFileError::Invalid))
        })
        .collect()
}

fn permissions(
    specs: Vec<PermissionSpec>,
    profiles: &ConstraintProfiles,
    faults: &mut Faults,
) -> Vec<Permission> {
    let mut permissions = Vec::with_capacity(specs.len());
    // Block by block: one that does not convert is left out, and those after it
    // still report their profiles at their own index.
    for (index, spec) in specs.into_iter().enumerate() {
        let converted = Permission::try_from(spec).map_err(ConfigFileError::Invalid);
        let Some(mut permission) = faults.keep(Place::Permission(index), converted) else {
            continue;
        };
        // Group names and user subjects are compared to IdP claims verbatim;
        // stray YAML whitespace would make a block silently match nobody.
        permission.subject.trim();
        for (at, grant) in permission.grants.iter_mut().enumerate() {
            let folded = apply_constraint_profile(profiles, &permission.subject, grant);
            faults.keep(
                Place::Grant(index, at),
                folded.map_err(ConfigFileError::Invalid),
            );
        }
        permissions.push(permission);
    }
    permissions
}
