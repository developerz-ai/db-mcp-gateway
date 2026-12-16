//! Short-lived cluster tokens for one run: record, issue, hand out once, end.
//! Design: website/docs/initial-idea/15-clusters-and-minting.md.
//!
//! The failure this module exists to prevent is a credential that outlives
//! its run. Three things end one, each without the others: the run's
//! `release_mints`, the expiry the issuer itself enforces (its
//! `exp`), and the sweep, which works from the state DB and so also finds what
//! a stopped gateway left behind.

mod audited;
mod release;
pub mod sweep;

pub use audited::SWEEP_TOOL;
pub use release::{Ended, ReleaseError, release};

use std::time::Duration;

use secrecy::SecretString;

/// Longest life of any minted credential.
pub const MAX_TTL_SECS: u32 = 3600;
/// Shortest: the API server issues no token below ten minutes.
pub const MIN_TTL_SECS: u32 = 600;
/// What one release may take at a cluster.
const CLUSTER_BUDGET: Duration = Duration::from_secs(15);

/// 32 random bytes as 64 hex characters: ASCII, with nothing to escape in a
/// URL, a shell or YAML. `None` without a random source.
pub fn random_value() -> Option<SecretString> {
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut()).ok()?;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Some(SecretString::from(hex))
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;

    use super::*;

    #[test]
    fn a_value_is_fresh_hex_and_never_printed() {
        let (a, b) = (random_value().unwrap(), random_value().unwrap());
        assert_ne!(a.expose_secret(), b.expose_secret());
        assert_eq!(a.expose_secret().len(), 64);
        assert!(a.expose_secret().bytes().all(|c| c.is_ascii_hexdigit()));
        assert!(!format!("{a:?}").contains(a.expose_secret()));
    }
}
