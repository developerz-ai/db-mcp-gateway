//! Resolve every secret reference in a parsed config and report each failure
//! with the server/database/tier it belongs to.

use std::borrow::Cow;

use crate::config::ConfigLoadError;
use crate::config::secret::{Password, SecretSite, SiteSecretError};

use super::ConfigFile;

impl ConfigFile {
    /// The first step of [`crate::config::Ready`]: tries every reference and
    /// reports all failures, each naming its server/database/tier.
    pub(crate) fn resolve_all_secrets(&self) -> Result<(), ConfigLoadError> {
        let errors = self.secret_errors();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(ConfigLoadError::Secrets(errors))
        }
    }

    /// Every secret reference that does not resolve, in file order. Resolved
    /// values are dropped immediately.
    pub fn secret_errors(&self) -> Vec<SiteSecretError> {
        self.secret_refs()
            .filter_map(|(site, password)| {
                password
                    .resolve()
                    .err()
                    .map(|error| SiteSecretError { site, error })
            })
            .collect()
    }

    fn secret_refs(&self) -> impl Iterator<Item = (SecretSite, Cow<'_, Password>)> {
        let databases = self.servers.iter().flat_map(|server| {
            server.databases.iter().flat_map(move |db| {
                let read = SecretSite::ReadPassword {
                    server: server.name.clone(),
                    database: db.name.clone(),
                };
                let write = db.write_password.as_ref().map(|password| {
                    let site = SecretSite::WritePassword {
                        server: server.name.clone(),
                        database: db.name.clone(),
                    };
                    (site, Cow::Borrowed(password))
                });
                std::iter::once((read, Cow::Borrowed(&db.password))).chain(write)
            })
        });
        let clusters = self.servers.iter().filter_map(|server| {
            let site = SecretSite::ClusterToken {
                server: server.name.clone(),
            };
            let token = server.kubernetes.as_ref()?.token_file.clone();
            Some((site, Cow::Owned(Password::File(token))))
        });
        let accounts = self.service_accounts.iter().enumerate();
        let tokens = accounts.flat_map(|(at, account)| {
            let label = account.label(at);
            account
                .tokens
                .iter()
                .enumerate()
                .map(move |(index, token)| {
                    let site = SecretSite::ServiceToken {
                        account: label.clone(),
                        index,
                    };
                    (site, Cow::Borrowed(token))
                })
        });
        databases.chain(clusters).chain(tokens)
    }
}
