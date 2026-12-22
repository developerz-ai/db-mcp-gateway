//! Why a Redis command was refused, worded for the agent that sent it: what
//! is wrong and what to send instead. It names the command or option, never
//! an argument value.

use super::ALLOWED_COMMANDS;

/// Longest command or option name echoed back; the rest is cut.
const MAX_ECHOED_NAME_CHARS: usize = 32;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum RejectReason {
    #[error("redis command must be a JSON array of strings, e.g. [\"GET\",\"key\"]")]
    Malformed,

    #[error(
        "redis command array is empty; send the command and its arguments, e.g. [\"GET\",\"key\"]"
    )]
    EmptyCommand,

    #[error("redis command argument {0} is not a string or number")]
    NonStringArgument(usize),

    #[error("redis command `{0}` is not in the read-only allowlist; {instead}", instead = instead_of(.0))]
    DisallowedCommand(String),

    #[error("redis command `{command}` does not allow option `{option}`")]
    DisallowedOption {
        command: &'static str,
        option: String,
    },

    #[error("redis command `{command}` is missing {what}")]
    MissingArgument {
        command: &'static str,
        what: &'static str,
    },

    #[error("redis command `{0}` needs COUNT to be a positive integer")]
    InvalidCount(&'static str),

    #[error("redis command `{0}` needs its count to be an integer")]
    NonIntegerCount(&'static str),

    #[error("redis command `{command}` needs {what} to be a plain integer, without spaces")]
    NonInteger {
        command: &'static str,
        what: &'static str,
    },
}

impl RejectReason {
    /// The argv itself is not well formed (as opposed to well formed but
    /// refused by policy). The tool layer answers these `invalid_arguments`.
    pub fn is_malformed(&self) -> bool {
        matches!(
            self,
            Self::Malformed
                | Self::EmptyCommand
                | Self::NonStringArgument(_)
                | Self::MissingArgument { .. }
                | Self::InvalidCount(_)
                | Self::NonIntegerCount(_)
                | Self::NonInteger { .. }
        )
    }
}

pub(super) fn echoed_name(requested: &str) -> String {
    requested.chars().take(MAX_ECHOED_NAME_CHARS).collect()
}

/// What to send instead of a command that is not offered.
fn instead_of(requested: &str) -> String {
    let name = requested.to_ascii_uppercase();
    if name.contains(char::is_whitespace) {
        return "each word is its own array element, e.g. [\"GET\",\"key\"]".to_owned();
    }
    let instead = match name.as_str() {
        "KEYS" | "RANDOMKEY" => "page through key names with SCAN and MATCH",
        "SELECT" => "the call's `database` argument is the logical database",
        "SORT" | "SORT_RO" => "read the elements with LRANGE, SMEMBERS or ZRANGE",
        "GETDEL" | "GETEX" | "GETSET" => "GET reads a value and leaves it as it is",
        "XREAD" | "XREADGROUP" | "XINFO" | "XPENDING" => "XRANGE and XREVRANGE read a stream",
        "BLPOP" | "BRPOP" | "BLMOVE" | "BLMPOP" | "LPOP" | "RPOP" => {
            "LRANGE reads a list and removes nothing"
        }
        "OBJECT" | "MEMORY" | "DEBUG" | "DUMP" => {
            "TYPE, TTL, STRLEN, HLEN, LLEN, SCARD, ZCARD and XLEN describe a key"
        }
        "EVAL" | "EVALSHA" | "EVAL_RO" | "EVALSHA_RO" | "FCALL" | "FCALL_RO" | "FUNCTION"
        | "SCRIPT" => "scripts are never run: send the reads one by one",
        "MULTI" | "EXEC" => "each call runs one command: use MGET or HMGET to read several values",
        _ => return format!("it takes {}", ALLOWED_COMMANDS.join(" ")),
    };
    instead.to_owned()
}
