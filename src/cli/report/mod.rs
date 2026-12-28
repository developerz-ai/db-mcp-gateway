//! `report`: what an operator should look at next, read from the audit log and
//! held against the grants. Reads the state DB (and the permissions store, for
//! its grants), changes nothing, and prints no statement, reason or param.
//!
//! A report that finds something is still a report: exit 0.

mod grants;
mod store;
mod text;

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use clap::Args;
use db_mcp_gateway::auth::session::SERVICE_SUBJECT_PREFIX;
use db_mcp_gateway::config::{Config, ConfigFile};
use db_mcp_gateway::state::audit::report::{self, Activity, Window};
use db_mcp_gateway::state::connect_error_class;
use serde::Serialize;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool};

use super::{CliError, ConfigArg, EXIT_OK};
use grants::{GrantReview, Review};
use store::Stored;

const STATE_DB: &str = "state DB (STATE_DB_URL)";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The whole report. Kept on this side, since a server that died without a word
/// ends no statement; and to a minute, for which a release's migration waits
/// for the lock on `audit_calls` that a reader holds.
const REPORT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Args)]
pub struct ReportArgs {
    #[command(flatten)]
    pub config: ConfigArg,
    /// How far back to look: whole days or hours, `14d` or `36h`.
    #[arg(long, default_value = "14d")]
    pub since: Since,
    /// Print one JSON object.
    #[arg(long)]
    pub json: bool,
}

/// `--since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Since {
    hours: i32,
}

impl Since {
    /// Ten years. A later start is after every row there can be.
    const MAX_HOURS: i32 = 3650 * 24;

    fn is_longer_than_days(self, days: u32) -> bool {
        i64::from(self.hours) > i64::from(days) * 24
    }
}

impl FromStr for Since {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, String> {
        let (count, hours_each) = match (raw.strip_suffix('d'), raw.strip_suffix('h')) {
            (Some(days), _) => (days, 24),
            (_, Some(hours)) => (hours, 1),
            _ => (raw, 0),
        };
        count
            .parse::<u16>()
            .ok()
            .map(|count| i32::from(count) * hours_each)
            .filter(|hours| (1..=Self::MAX_HOURS).contains(hours))
            .map(|hours| Self { hours })
            .ok_or_else(|| "expected whole days or hours, such as 14d or 36h".to_string())
    }
}

impl fmt::Display for Since {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.hours % 24 {
            0 => write!(f, "{}d", self.hours / 24),
            _ => write!(f, "{}h", self.hours),
        }
    }
}

/// The whole answer. `--json` prints it as it is, and scripts read its keys
/// (website/docs/deployment/cli.md): add keys, never rename one.
#[derive(Debug, Serialize)]
struct Report {
    since: String,
    #[serde(flatten)]
    window: Window,
    retention_days: u32,
    #[serde(flatten)]
    activity: Activity,
    grants: GrantReview,
}

pub async fn run(args: ReportArgs) -> Result<u8, CliError> {
    let config = ConfigFile::from_file(&args.config.config)?;
    let collected = tokio::time::timeout(REPORT_TIMEOUT, collect(&config, args.since));
    let report = collected.await.map_err(|_| CliError::Database {
        database: STATE_DB,
        reason: format!(
            "no full answer in {} s: use a shorter --since, or check that the server answers",
            REPORT_TIMEOUT.as_secs()
        ),
    })??;
    if args.json {
        let json = serde_json::to_string_pretty(&report)
            .map_err(|err| CliError::Invalid(format!("could not render the report: {err}")))?;
        println!("{json}");
    } else {
        print!("{}", text::render(&report));
    }
    Ok(EXIT_OK)
}

async fn collect(config: &ConfigFile, since: Since) -> Result<Report, CliError> {
    let (url, retention_days) = environment()?;
    let pool = state_pool(&url)?;
    let failed = |err| database_error(STATE_DB, &err);

    let mut tx = report::begin(&pool).await.map_err(failed)?;
    let window = report::window(&mut tx, since.hours).await.map_err(failed)?;
    tx.rollback().await.map_err(failed)?;
    // Between the transactions, which take the pool's one connection.
    let judged = match not_covered(since, retention_days, &window) {
        Some(why) => Err(why),
        None => Ok(store::stored_grants(config, &pool).await?),
    };

    let mut tx = report::begin(&pool).await.map_err(failed)?;
    let activity = report::activity(&mut tx, &window).await.map_err(failed)?;
    let grants = match judged {
        Err(why) => GrantReview::not_judged(why),
        Ok(stored) => review(&mut tx, config, stored, &window)
            .await
            .map_err(failed)?,
    };
    tx.rollback().await.map_err(failed)?;
    Ok(Report {
        since: since.to_string(),
        window,
        retention_days,
        activity,
        grants,
    })
}

/// Why the log does not hold every call of the window, if it may not: then a
/// call that is missing proves nothing.
fn not_covered(since: Since, retention_days: u32, window: &Window) -> Option<String> {
    if since.is_longer_than_days(retention_days) {
        return Some(format!(
            "the window ({since}) is longer than the audit log keeps calls \
             (AUDIT_RETENTION_DAYS = {retention_days}), so a grant without a call may have had \
             one that is gone"
        ));
    }
    match window.log_starts {
        None => Some("the audit log is empty".to_string()),
        Some(at) if at > window.from => Some(format!(
            "the audit log starts at {}, inside this window, so a grant without a call may have \
             had one before; use a shorter --since",
            text::time(at)
        )),
        Some(_) => None,
    }
}

async fn review(
    conn: &mut PgConnection,
    config: &ConfigFile,
    stored: BTreeMap<String, Stored>,
    window: &Window,
) -> Result<GrantReview, sqlx::Error> {
    let mut review = Review::of(config, stored);
    report::for_each_use(conn, window, |used| review.note(used)).await?;
    let accounts: Vec<String> = config
        .service_accounts
        .iter()
        .map(|account| format!("{SERVICE_SUBJECT_PREFIX}{}", account.name))
        .collect();
    let silent = report::without_calls(conn, window, &accounts).await?;
    Ok(review.finish(silent))
}

/// `STATE_DB_URL` and `AUDIT_RETENTION_DAYS`, by boot's rules and defaults.
/// Not all of [`Config::from_env`]: it refuses a host without the TLS files,
/// and a scheduled report listens nowhere.
fn environment() -> Result<(String, u32), CliError> {
    const RETENTION: &str = "AUDIT_RETENTION_DAYS";
    let refused = Config::env_errors()
        .into_iter()
        .find(|err| err.variable() == RETENTION);
    if let Some(err) = refused {
        return Err(CliError::Invalid(err.to_string()));
    }
    let defaults = Config::default();
    let url = std::env::var("STATE_DB_URL").unwrap_or(defaults.state_db.url);
    let days = std::env::var(RETENTION)
        .ok()
        .and_then(|days| days.parse().ok());
    Ok((url, days.unwrap_or(defaults.audit_retention_days)))
}

/// One connection, opened at the first read. Not `state::connect`: that one
/// migrates, and turns away a role that may only read.
fn state_pool(url: &str) -> Result<PgPool, CliError> {
    let options = PgConnectOptions::from_str(url)
        .map_err(|err| database_error(STATE_DB, &err))?
        // Unnamed statements only: a named one fails behind a transaction-mode
        // pooler.
        .statement_cache_capacity(0);
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(CONNECT_TIMEOUT)
        .connect_lazy_with(options))
}

/// `err` by its class, with what to do about the ones an operator can cure.
fn database_error(database: &'static str, err: &sqlx::Error) -> CliError {
    let sqlstate = err.as_database_error().and_then(|db| db.code());
    let remedy = match sqlstate.as_deref() {
        Some("42501") => {
            ": the role needs SELECT on audit_calls and audit_call_intents, and with the grants \
             in this database also on permissions_users, permissions_databases and \
             permissions_grants"
        }
        Some("42P01" | "42703") => {
            ": the schema is not this build's; run the report of the release that serves"
        }
        Some("57014") => ": a query took too long and was stopped; use a shorter --since",
        _ => "",
    };
    CliError::Database {
        database,
        reason: format!("{}{remedy}", connect_error_class(err)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn since_takes_whole_days_and_hours() {
        for (raw, hours, shown) in [
            ("14d", 336, "14d"),
            ("36h", 36, "36h"),
            ("48h", 48, "2d"),
            ("3650d", 87_600, "3650d"),
        ] {
            let since: Since = raw.parse().unwrap();
            assert_eq!(since.hours, hours, "{raw}");
            assert_eq!(since.to_string(), shown, "{raw}");
        }
        for bad in ["", "d", "14", "0d", "-1d", "1.5d", "3651d", "2w", "14 d"] {
            assert!(bad.parse::<Since>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_window_of_exactly_the_retention_is_covered() {
        let since: Since = "90d".parse().unwrap();
        assert!(!since.is_longer_than_days(90));
        assert!(since.is_longer_than_days(89));
    }
}
