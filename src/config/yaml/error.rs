//! `ConfigFileError`: every way a config file is refused.

use std::path::PathBuf;

use crate::config::schema::ServerKind;
use crate::config::shown::{Name, path_name, shown_path};

use super::parse_detail::parse_detail;

#[derive(Debug, thiserror::Error)]
pub enum ConfigFileError {
    #[error("failed to read config file {}", path_name(.path))]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// Carries a *position* and the *schema's* expectations — never a byte of
    /// the file's content.
    ///
    /// This variant deliberately has no `#[source]` and keeps no rendered
    /// parser text. It used to hold both, on the reasoning that `Display`
    /// suppressed them and only callers who opted into walking the chain would
    /// see them. That reasoning was wrong: `main` returns `anyhow::Result`, and
    /// `anyhow`'s `Debug` renders the whole `Caused by:` chain when `main`
    /// returns `Err`. A password mis-pasted into an enum-typed field printed
    /// verbatim to the terminal on boot:
    ///
    /// ```text
    /// Caused by:
    ///     unknown variant `hunter2`, expected one of postgres, mysql, ...
    /// ```
    ///
    /// So the chain is severed here instead. Attaching a `#[source]` to this
    /// variant re-opens it — the leak is one attribute away, which is why there
    /// is a test for it.
    ///
    /// [`Self::Parse::detail`] survives because it holds only our own schema's
    /// names and our own words — see [`parse_detail`].
    #[error("{}{location}: invalid configuration{detail}", shown_path(.path))]
    Parse {
        path: PathBuf,
        /// `:line:column` when the parser knows it, empty otherwise.
        location: String,
        /// What the schema expected there, empty when nothing safe is known.
        detail: String,
    },
    /// A failure found after the parse, and the item it is about. Only a
    /// config read from a file has a position to give.
    #[error("{position}: {error}")]
    At {
        /// `path:line:column`, then the entry where the message may have to
        /// hold its name back ([`super::faults::Place::entry`]).
        position: String,
        error: Box<ConfigFileError>,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
    /// A mistake a released 2.x boots with: a warning at boot and at a reload,
    /// an error in `--check`, refused from 3.0 on.
    #[error("{0}; gateway 2.x still boots with it, 3.0 will not")]
    Deprecated(String),
    /// CLAUDE.md: "Never run as DB superuser. Per-DB read-only roles, full
    /// stop." Split out from `Invalid` so callers (structured loggers, tests,
    /// future admin surfaces) classify this outcome by variant rather than
    /// substring-matching a message that's free to evolve.
    #[error(
        "database {} in server {} connects as `{role}`, \
         the stock superuser for `{kind:?}`. The gateway must never hold a \
         superuser credential — create a per-database read-only role and use \
         that instead (see \
         https://developerz-ai.github.io/db-mcp-gateway/docs/initial-idea/credentials)",
        Name(.db_name),
        Name(.server_name)
    )]
    StockSuperuserRole {
        role: String,
        kind: ServerKind,
        db_name: String,
        server_name: String,
    },
    /// Blank/whitespace-only `host` on a `logging.stream[].kind: syslog` sink.
    /// Split out from `Invalid` so callers (structured loggers, tests, future
    /// admin surfaces) classify this outcome by variant rather than
    /// substring-matching a message that's free to evolve. Same rationale as
    /// [`Self::StockSuperuserRole`]. The `index` names the sink position so an
    /// operator with several sinks can point at the offending one.
    #[error(
        "logging.stream[{index}] syslog `host` must be non-blank — a blank \
         host deserializes cleanly but fails DNS on every audit event inside \
         the detached delivery task, which drops silently"
    )]
    SyslogSinkBlankHost { index: usize },
    /// Port `0` on a `logging.stream[].kind: syslog` sink. Port 0 is the
    /// wildcard "any port" for socket binds, not a valid destination — a
    /// `send_to` targeting it fails at delivery time. Rejected at boot for the
    /// same operator-visibility reason as [`Self::SyslogSinkBlankHost`].
    #[error(
        "logging.stream[{index}] syslog `port` must be non-zero — port 0 is a \
         bind wildcard, not a valid destination, and every send would fail at \
         delivery time"
    )]
    SyslogSinkZeroPort { index: usize },
    #[error(
        "logging.stream[{index}] syslog `transport: tls` needs `ca_file` — the \
         receiver's certificate is checked against that CA only, never system roots"
    )]
    SyslogSinkTlsNeedsCaFile { index: usize },
    #[error(
        "logging.stream[{index}] syslog `ca_file` is set but `transport` is not \
         `tls`; the CA would be silently unused — set `transport: tls` or drop `ca_file`"
    )]
    SyslogSinkCaFileWithoutTls { index: usize },
    /// Two or more validation failures, in file order. Built only by
    /// [`Self::from_errors`], so it never holds fewer than two or a nested
    /// `Many`; a single failure keeps its own variant.
    #[error("{} config errors:\n{}", .0.len(), render_each(.0))]
    Many(Vec<ConfigFileError>),
}

fn render_each(errors: &[ConfigFileError]) -> String {
    errors
        .iter()
        .map(|err| format!("  - {err}"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl ConfigFileError {
    /// The error itself when there is one, [`Self::Many`] otherwise — so
    /// callers matching one variant keep working for a config with one mistake.
    pub(super) fn from_errors(mut errors: Vec<ConfigFileError>) -> Self {
        if errors.len() == 1 {
            return errors.remove(0);
        }
        Self::Many(errors)
    }

    /// Every individual failure this error carries, in file order.
    pub fn into_list(self) -> Vec<ConfigFileError> {
        match self {
            Self::Many(errors) => errors,
            other => vec![other],
        }
    }

    /// Build a `Parse` error with location information extracted up-front.
    /// Operators read `Display` first; making them dig through `source()`
    /// for line numbers is the polish #16 is fixing. `source` is read, then
    /// dropped: storing it would put the file's own bytes into the error.
    pub(super) fn parse_from(path: PathBuf, source: serde_saphyr::Error) -> Self {
        let location = source
            .location()
            .map(|loc| format!(":{}:{}", loc.line(), loc.column()))
            .unwrap_or_default();
        ConfigFileError::Parse {
            path,
            location,
            detail: parse_detail(&source),
        }
    }
}
