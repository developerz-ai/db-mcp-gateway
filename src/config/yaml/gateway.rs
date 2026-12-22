//! `gateway:` — deployment-wide settings, and the `env: production` rule that
//! inline literal secrets never ship.

use serde::Deserialize;

use super::faults::{Faults, Place};
use super::{ConfigFile, ConfigFileError};
use crate::config::secret::Password;
use crate::config::shown;

/// Deployment-wide settings. Bind address, state DB and TLS stay env-driven
/// (`GATEWAY_BIND`, `STATE_DB_URL`, `TLS_*`); only what has no env twin lives here.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayBlock {
    #[serde(default)]
    pub env: Environment,
}

/// `production` rejects inline literal secrets at boot; `development` (the
/// default, so local configs keep working) tolerates them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Environment {
    #[default]
    Development,
    Production,
}

impl ConfigFile {
    /// Spec 05: a literal password or token in a production config is a secret
    /// committed to whatever repo holds the YAML. Elsewhere a literal is judged
    /// only when it holds a reference: 2.x logs in with the text of such a
    /// password, and has always refused such a token, which has no token's
    /// shape. Names the field, never the value.
    pub(super) fn check_literals(&self, faults: &mut Faults) {
        let production = self.gateway.env == Environment::Production;
        let is_literal = |secret: &Password| matches!(secret, Password::Literal(_));
        for (index, server) in self.servers.iter().enumerate() {
            for (at, db) in server.databases.iter().enumerate() {
                let place = Place::Database(index, at);
                let secrets = [
                    ("password", Some(&db.password)),
                    ("write_password", db.write_password.as_ref()),
                ];
                for (field, secret) in secrets {
                    let site = format!(
                        "servers[{}].databases[{}].{field}",
                        shown(&server.name),
                        shown(&db.name)
                    );
                    if production && secret.is_some_and(is_literal) {
                        faults.add(place, literal_error(&site));
                    } else if secret.is_some_and(Password::is_broken_reference) {
                        let what = format!(
                            "{site} is not a valid secret reference, so its text is used as a \
                             literal password; {WHOLE_REFERENCE}"
                        );
                        faults.deprecate(place, field, what);
                    }
                }
            }
        }
        for (index, account) in self.service_accounts.iter().enumerate() {
            let site = format!("service_accounts[{}].token", account.label(index));
            let place = Place::ServiceAccount(index);
            if production && account.tokens.iter().any(is_literal) {
                faults.add(place, literal_error(&site));
            } else if account.tokens.iter().any(Password::is_broken_reference) {
                let what = format!("{site} is not a valid secret reference; {WHOLE_REFERENCE}");
                faults.add(place, ConfigFileError::Invalid(what));
            }
        }
    }
}

const WHOLE_REFERENCE: &str =
    "the whole value must be `${ENV:NAME}` or `${FILE:/path}`, with nothing around it";

fn literal_error(field: &str) -> ConfigFileError {
    ConfigFileError::Invalid(format!(
        "{field} is an inline literal, which `gateway.env: production` rejects — \
         use `${{ENV:NAME}}` or `${{FILE:/path}}`"
    ))
}
