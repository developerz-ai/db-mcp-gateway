//! `service_accounts:` checks: name shape, group cross-reference, the admin
//! gate, and per-account limits.

use std::collections::HashSet;

use crate::config::schema::{Permission, ServiceAccount, is_service_name};
use crate::config::shown::Name;

use super::faults::{Faults, Place};
use super::{AdminConfig, ConfigFileError};

pub(super) fn validate_service_accounts(
    accounts: &[ServiceAccount],
    permissions: &[Permission],
    admin: &AdminConfig,
    faults: &mut Faults,
) {
    let groups: HashSet<&str> = permissions.iter().filter_map(Permission::group).collect();
    let mut names: HashSet<&str> = HashSet::new();
    for (index, account) in accounts.iter().enumerate() {
        let duplicate = !names.insert(account.name.as_str());
        faults.keep(
            Place::ServiceAccount(index),
            validate_service_account(account, duplicate, &groups, admin)
                .map_err(ConfigFileError::Invalid),
        );
    }
}

fn validate_service_account(
    account: &ServiceAccount,
    duplicate: bool,
    groups: &HashSet<&str>,
    admin: &AdminConfig,
) -> Result<(), String> {
    // The refused value is not echoed: it may be a token.
    if !is_service_name(&account.name) {
        return Err(
            "a service account name must match ^[a-z0-9][a-z0-9-]{0,62}$ (lowercase; it \
             becomes the audit identity `service:<name>`)"
                .to_string(),
        );
    }
    let name = Name(&account.name);
    if duplicate {
        return Err(format!("duplicate service account name {name}"));
    }
    if account.group.is_empty() {
        return Err(format!(
            "service account {name} must name a permissions group"
        ));
    }
    // A token whose group has no `permissions:` block is almost always
    // a typo'd group name; it would authenticate cleanly and then
    // silently reach nothing. Same fail-fast rule as grants on unknown
    // servers. The group is not echoed: `token:` is the key beside it.
    if !groups.contains(account.group.as_str()) {
        return Err(format!(
            "service account {name}: its `group:` has no `permissions:` block — declare \
             the group there first (an empty `grants:` list recognizes the group while \
             granting nothing)"
        ));
    }
    if account.max_concurrent_requests == Some(0) {
        return Err(format!(
            "service account {name} has `max_concurrent_requests: 0`, which admits no \
             request; omit it for the per-identity default or set a positive value"
        ));
    }
    // The admin middleware gates on group membership alone, so this
    // boot gate is what keeps a service token off `/admin/*` without
    // widening that middleware. Rejected at boot, not trusted to review.
    if let AdminConfig::Enabled { group, .. } = admin
        && account.group == group.as_str()
    {
        return Err(format!(
            "service account {name} maps to group {}, which is the admin group — a \
             service token must never authorize `/admin/*`; give the service its own group",
            Name(&account.group)
        ));
    }
    Ok(())
}
