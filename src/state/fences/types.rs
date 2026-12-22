//! A caller's fence, validated once at the tool edge: its key and its epoch.
//! And the two ways to come away without a turn on it.

/// Longest byte length of a fence key.
pub const FENCE_KEY_MAX_BYTES: usize = 256;

/// Highest epoch accepted: 2^53 - 1, the largest integer a JSON number keeps
/// exactly in a client that parses numbers as doubles (JavaScript). Above it,
/// two epochs can reach the gateway as one value and an old lease would pass
/// as the new one.
pub const FENCE_EPOCH_MAX: u64 = (1 << 53) - 1;

/// A caller-chosen name for one unit of work: 1 to [`FENCE_KEY_MAX_BYTES`]
/// bytes, no control character.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FenceKey(String);

/// A holder's epoch: 0 to [`FENCE_EPOCH_MAX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FenceEpoch(pub(super) i64);

/// Why a caller's fence is not one the gateway accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FenceError {
    #[error("`fence.key` must not be empty")]
    EmptyKey,
    #[error("`fence.key` exceeds {FENCE_KEY_MAX_BYTES} bytes")]
    KeyTooLong,
    #[error("`fence.key` contains a control character")]
    ControlCharacter,
    #[error("`fence.epoch` exceeds {FENCE_EPOCH_MAX} (2^53 - 1)")]
    EpochTooLarge,
}

impl FenceKey {
    pub fn parse(raw: &str) -> Result<Self, FenceError> {
        if raw.is_empty() {
            return Err(FenceError::EmptyKey);
        }
        if raw.len() > FENCE_KEY_MAX_BYTES {
            return Err(FenceError::KeyTooLong);
        }
        if raw.chars().any(char::is_control) {
            return Err(FenceError::ControlCharacter);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<u64> for FenceEpoch {
    type Error = FenceError;

    fn try_from(raw: u64) -> Result<Self, FenceError> {
        if raw > FENCE_EPOCH_MAX {
            return Err(FenceError::EpochTooLarge);
        }
        i64::try_from(raw)
            .map(Self)
            .map_err(|_| FenceError::EpochTooLarge)
    }
}

impl FenceEpoch {
    pub fn get(self) -> u64 {
        // Non-negative by construction and by the column's CHECK.
        self.0.unsigned_abs()
    }
}

impl std::fmt::Display for FenceEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

/// A validated fence: the key and the epoch its holder claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub key: FenceKey,
    pub epoch: FenceEpoch,
}

/// The `(server, database)` a fence key lives on.
#[derive(Debug, Clone, Copy)]
pub struct FenceScope<'a> {
    pub server: &'a str,
    pub database: &'a str,
}

/// The recorded epoch is above the caller's: another holder owns the work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stale {
    pub recorded: FenceEpoch,
}

/// Why a call got no turn on its key, or may not use the one it has. Nothing
/// may be sent for it.
#[derive(Debug, thiserror::Error)]
pub enum TurnError {
    #[error("other calls held the fence key for as long as this one could wait")]
    KeyBusy,
    #[error("no fence connection came free for this caller")]
    NoSlot,
    #[error("too little of the request is left to send the write")]
    TooLate,
    /// The source can name the state DB's host and role: log its class only.
    #[error("the fence store did not answer")]
    State(#[from] sqlx::Error),
    /// The commit of the epoch failed or got no answer: it may be recorded.
    /// Of the source, log the class only.
    #[error("the fence store did not confirm the epoch")]
    Unconfirmed(#[source] sqlx::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_bounded_and_free_of_control_characters() {
        assert_eq!(FenceKey::parse(""), Err(FenceError::EmptyKey));
        let long = "k".repeat(FENCE_KEY_MAX_BYTES + 1);
        assert_eq!(FenceKey::parse(&long), Err(FenceError::KeyTooLong));
        assert_eq!(FenceKey::parse("a\nb"), Err(FenceError::ControlCharacter));
        let max = "k".repeat(FENCE_KEY_MAX_BYTES);
        assert_eq!(FenceKey::parse(&max).map(|k| k.0), Ok(max.clone()));
        assert_eq!(FenceKey::parse("task:42").unwrap().as_str(), "task:42");
    }

    #[test]
    fn epoch_stops_at_the_largest_exact_json_double() {
        assert_eq!(FenceEpoch::try_from(0).map(FenceEpoch::get), Ok(0));
        let max = FENCE_EPOCH_MAX;
        assert_eq!(max, 9_007_199_254_740_991);
        assert_eq!(FenceEpoch::try_from(max).map(FenceEpoch::get), Ok(max));
        for over in [max + 1, max + 2, u64::MAX] {
            assert_eq!(FenceEpoch::try_from(over), Err(FenceError::EpochTooLarge));
        }
        assert!(FenceEpoch::try_from(2).unwrap() > FenceEpoch::try_from(1).unwrap());
    }
}
