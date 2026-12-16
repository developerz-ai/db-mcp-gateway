//! End one recorded token at its cluster.

use chrono::Utc;

use crate::config::ConfigFile;
use crate::exec::k8s::token::{CLOCK_SKEW, revoke_token};
use crate::exec::k8s::{ClusterClient, ClusterError};
use crate::state::mints::Mint;

use super::CLUSTER_BUDGET;

/// How a token came to its end.
#[derive(Debug)]
pub enum Ended {
    /// Its Secret is gone from the cluster that issued it.
    Deleted,
    /// That cluster can no longer be asked, for this reason, and refuses the
    /// token by its expiry alone.
    Expired(ReleaseError),
}

#[derive(Debug, thiserror::Error)]
pub enum ReleaseError {
    /// The server left the config, so the gateway no longer holds the login
    /// that could end the token.
    #[error("the issuing server is no longer configured")]
    NotConfigured,
    /// Nothing by that name there, and "there" is not where it was made.
    #[error("the server entry points at another cluster than the one that issued it")]
    OtherTarget,
    #[error(transparent)]
    Cluster(#[from] ClusterError),
}

impl ReleaseError {
    /// The cluster itself did not answer, so the next token on it would not
    /// fare better.
    pub fn is_target_down(&self) -> bool {
        matches!(
            self,
            Self::Cluster(ClusterError::Unreachable | ClusterError::Timeout)
        )
    }
}

/// Idempotent: a token already gone is released, provided the gateway looked
/// where it was made. Where it no longer can, the expiry settles it: every
/// token handed out lives at most [`CLOCK_SKEW`] past `expires_at`, and nobody
/// was ever given any other.
pub async fn release(config: &ConfigFile, mint: &Mint) -> Result<Ended, ReleaseError> {
    match delete(config, mint).await {
        Ok(()) => Ok(Ended::Deleted),
        Err(why @ (ReleaseError::NotConfigured | ReleaseError::OtherTarget))
            if mint.expires_at + CLOCK_SKEW < Utc::now() =>
        {
            Ok(Ended::Expired(why))
        }
        Err(err) => Err(err),
    }
}

async fn delete(config: &ConfigFile, mint: &Mint) -> Result<(), ReleaseError> {
    let server = config
        .servers
        .iter()
        .find(|server| server.name == mint.server_name && server.kubernetes.is_some())
        .ok_or(ReleaseError::NotConfigured)?;
    let client = ClusterClient::open(server, CLUSTER_BUDGET).await?;
    let existed = revoke_token(&client, &mint.namespace, &mint.handle).await?;
    if existed || client.target() == mint.target {
        Ok(())
    } else {
        Err(ReleaseError::OtherTarget)
    }
}
