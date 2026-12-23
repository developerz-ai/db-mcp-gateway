//! What a result that leaves something out says to do next. Of a read, how to
//! get the rest. Of a change that was made, never that: paging and a raised
//! cap both send the statement once more.

use crate::config::ServerKind;

use super::{Sizing, TruncatedBy};

/// What the call did to the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::tools) enum Effect {
    Nothing,
    /// A `dry_run`.
    RolledBack,
    Committed,
}

const COMMITTED: &str = "the statement ran, once: `rows_affected` says what it changed. Not \
                         everything it returned is shown; a SELECT reads what is still there. Do \
                         not send the statement again: it would run again";

impl Sizing {
    /// The rows are what a change returned: its own words for what is missing,
    /// cut cells included.
    pub fn of_a_change(&mut self, effect: Effect) {
        if effect == Effect::Nothing || !(self.truncated || self.cells_truncated > 0) {
            return;
        }
        self.hint = Some(match effect {
            Effect::Committed => COMMITTED.to_owned(),
            Effect::RolledBack | Effect::Nothing => rolled_back(self.truncated_by),
        });
    }
}

fn rolled_back(by: Option<TruncatedBy>) -> String {
    let more = match by {
        Some(TruncatedBy::Limit) => "a larger `limit` shows more of those it would return",
        Some(TruncatedBy::GrantRowLimit) => "your grant caps how many of them are shown",
        Some(TruncatedBy::ByteCap) => {
            "RETURNING fewer or narrower columns, or a larger `max_bytes` where you set one, shows \
             more of what it would return"
        }
        // Every row is there, only cells are cut.
        None => "a larger `max_cell_bytes` shows the cut cells whole",
    };
    format!(
        "the statement was rolled back: `rows_affected` says how many rows it would change; \
         {more}. Every run, this one too, advances sequences for good, and what its triggers do \
         outside the transaction stays done"
    )
}

pub(super) fn of_a_read(by: TruncatedBy, kind: ServerKind) -> String {
    let cause = match by {
        TruncatedBy::Limit => "more rows match: raise `limit`, or page",
        TruncatedBy::GrantRowLimit => "your grant caps the rows per call: page",
        TruncatedBy::ByteCap => {
            "the result hit the byte cap: select fewer or narrower columns, set \
             `max_cell_bytes`, or page"
        }
    };
    let paging = match kind {
        ServerKind::Mongo => {
            "with run_query: sort on `_id` and filter `{\"_id\": {\"$gt\": <last _id>}}`"
        }
        ServerKind::Redis => "with the reply's SCAN cursor, or a narrower range",
        ServerKind::Postgres | ServerKind::Mysql | ServerKind::Mssql | ServerKind::Kubernetes => {
            "with run_query by key: ORDER BY a unique key, then WHERE key > the last row's key"
        }
    };
    format!("{cause} {paging}")
}
