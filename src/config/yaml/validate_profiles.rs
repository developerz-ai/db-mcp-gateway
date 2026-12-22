//! Boot checks for the plan-101 O13 config shapes: `except:` on wildcard
//! grants, and `connect_name`. (Constraint profiles are resolved — and an
//! unknown name rejected — at parse time, `schema::apply_constraint_profile`.)

use crate::config::schema::{Database, Grant, Server, ServerKind, Subject};
use crate::config::shown::Name;

use super::ConfigFileError;

/// `except:` narrows a `database: "*"` grant; on a named database it means
/// nothing. Every entry must name a declared database, so a typo cannot leave
/// the database it meant to exclude covered.
pub(super) fn validate_except(
    subject: &Subject,
    grant: &Grant,
    servers: &[Server],
) -> Result<(), ConfigFileError> {
    if grant.except.is_empty() {
        return Ok(());
    }
    if grant.database != "*" {
        return Err(invalid(format!(
            "permission {subject} grant on {}/{} sets `except:`, which only applies \
             to `database: \"*\"`",
            Name(&grant.server),
            Name(&grant.database)
        )));
    }
    for name in &grant.except {
        let declared = servers
            .iter()
            .filter(|s| grant.server == "*" || grant.server == s.name)
            .any(|s| s.databases.iter().any(|d| d.name == *name));
        if !declared {
            return Err(invalid(format!(
                "permission {subject} grant on {} excepts unknown database {}",
                Name(&grant.server),
                Name(name)
            )));
        }
    }
    Ok(())
}

/// A blank `connect_name` would connect to the server's default database; a
/// Redis database is addressed by its index `name`, so it has none.
pub(super) fn validate_connect_name(server: &Server, db: &Database) -> Result<(), ConfigFileError> {
    let Some(connect_name) = &db.connect_name else {
        return Ok(());
    };
    if server.kind == ServerKind::Redis {
        return Err(invalid(format!(
            "database {} in redis server {} sets `connect_name`; a redis database \
             is addressed by its index `name` — remove it",
            Name(&db.name),
            Name(&server.name)
        )));
    }
    if connect_name.trim().is_empty() {
        return Err(invalid(format!(
            "database {} in server {} has empty `connect_name`; omit it to connect \
             to `name`",
            Name(&db.name),
            Name(&server.name)
        )));
    }
    Ok(())
}

fn invalid(message: String) -> ConfigFileError {
    ConfigFileError::Invalid(message)
}
