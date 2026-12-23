//! Row collection for one statement: stream it, weigh each row before and
//! after decoding, and stop collecting when the result budget runs out.

use std::time::Duration;

use futures::{Stream, StreamExt};
use serde_json::Value;
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgArgumentBuffer, PgArguments, PgQueryResult, PgRow, PgTypeInfo};
use sqlx::query::Query;
use sqlx::{
    Column, Either, Encode, Executor, Postgres, Row, SqlSafeStr, Transaction, Type, TypeInfo,
};
use tokio::sync::Semaphore;

use super::super::adapter::ExecError;
use super::super::budget::ResultBudget;
use super::super::query::{ExecQuery, QueryParam};
use super::super::sql_guard::Access;
use super::decode::{RowWeight, decode_row, decoders};
use super::error::{Origin, classify};

/// A row at least this big on the wire decodes under the adapter's
/// large-row gate. Decoding copies the row, and an array can decode to
/// several times its wire size before the byte cap sees it.
const LARGE_ROW_BYTES: usize = 1024 * 1024;

/// How many large rows one adapter decodes at a time.
pub(super) const LARGE_ROW_DECODES: usize = 2;

/// How long a read past its cap is read on for, and how much of it, before it
/// is cancelled. Its rows are already on their way, so what is left of a read
/// that is all but done arrives sooner than a cancel would get anywhere; one
/// that is not has then cost this much more.
const FINISH_WITHIN: Duration = Duration::from_millis(20);
const FINISH_BYTES: usize = 256 * 1024;

/// What a row weighs on the wire besides its cells, about.
const ROW_OVERHEAD: usize = 32;

/// Rows collected so far plus what the stream said about the statement.
pub(super) struct Collected {
    pub(super) columns: Vec<String>,
    /// The server's type name per column (`int4`, `text`, …).
    pub(super) column_types: Vec<String>,
    pub(super) rows: Vec<Vec<Value>>,
    pub(super) truncated: bool,
    /// The statement ran to its end: there is nothing left to cancel. Only a
    /// truncated read can be cut off before it.
    pub(super) finished: bool,
    pub(super) rows_affected: u64,
}

/// Stream the statement, collecting rows until the budget runs out. A read
/// stops there (the caller cancels the rest); a write keeps draining so the
/// statement runs to completion and its `rows_affected` is exact.
/// `params` are bound after `query.binds`. `money_digits` is the session's
/// `money` scale (see `decode`).
pub(super) async fn stream_rows(
    tx: &mut Transaction<'_, Postgres>,
    query: &ExecQuery<'_>,
    params: &[QueryParam],
    origin: &Origin<'_>,
    large_rows: &Semaphore,
    money_digits: u8,
) -> Result<Collected, ExecError> {
    let mut budget = ResultBudget::new(query.row_limit);
    let mut collected = Collected {
        columns: Vec::new(),
        column_types: Vec::new(),
        rows: Vec::new(),
        truncated: false,
        finished: true,
        rows_affected: 0,
    };
    let mut decoders_for_rows = Vec::new();

    // Parsed and bound here, unnamed, in one driver call: the driver parses
    // again if it had to look a type up in between.
    // Running the caller's SQL is this path's job: the guard, the grant and
    // the role's privileges bound it, not sqlx.
    let sqlx_query = bound_query(sqlx::AssertSqlSafe(query.sql), query.binds, params);
    // `Executor::fetch_many` (not the deprecated `Query::fetch_many`) is the
    // one stream that yields the statement's completion — and with it
    // `rows_affected` — alongside its rows.
    let mut stream = (&mut **tx).fetch_many(sqlx_query);
    while let Some(item) = stream.next().await {
        let row = match item.map_err(|e| classify(e, origin, query.sql))? {
            Either::Left(done) => {
                collected.rows_affected += done.rows_affected();
                continue;
            }
            Either::Right(row) => row,
        };
        if collected.truncated {
            continue; // draining a write
        }
        if collected.columns.is_empty() {
            collected.columns = row.columns().iter().map(|c| c.name().to_string()).collect();
            collected.column_types = row
                .columns()
                .iter()
                .map(|c| c.type_info().name().to_string())
                .collect();
            decoders_for_rows = decoders(&row, money_digits);
        }
        // Cheapest check first, and nothing is decoded that cannot be kept:
        // not the row past the row cap, not a row whose wire form alone is
        // past the byte cap or finds no memory. Only then is the decoded row
        // weighed.
        let wire_len = wire_len(&row);
        let roomy = budget.has_row_left() && budget.fits_wire(wire_len);
        let admitted = roomy && budget.reserve(wire_len) && {
            let _gate = if wire_len >= LARGE_ROW_BYTES {
                // The gate is never closed; were it, refuse rather than
                // decode ungated.
                Some(
                    large_rows
                        .acquire()
                        .await
                        .map_err(|_| ExecError::Unavailable)?,
                )
            } else {
                None
            };
            // A JSON cell is weighed while it is parsed; every other type is
            // bounded by its wire size and weighed once decoded.
            let decoded = decode_row(&row, &decoders_for_rows, RowWeight::new(&budget));
            decoded.is_ok_and(|decoded| budget.push(decoded))
        };
        // Before anything is waited for: a row can be 32 MiB.
        drop(row);
        if !admitted {
            budget.stop();
            collected.truncated = true;
            if query.access == Access::ReadOnly {
                collected.finished = finishes(&mut stream).await;
                break;
            }
        }
    }
    collected.rows = budget.into_rows();
    Ok(collected)
}

/// Read `rest` on, keeping none of it, to see whether the statement ends
/// within [`FINISH_WITHIN`] and [`FINISH_BYTES`]. One that ends in an error
/// did not finish: its transaction has to be rolled back.
async fn finishes(
    rest: &mut (impl Stream<Item = Result<Either<PgQueryResult, PgRow>, sqlx::Error>> + Unpin),
) -> bool {
    let to_the_end = async {
        let mut left = FINISH_BYTES;
        while let Some(item) = rest.next().await {
            let taken = match item {
                Ok(Either::Left(_)) => 0,
                Ok(Either::Right(row)) => ROW_OVERHEAD + wire_len(&row),
                Err(_) => return false,
            };
            let Some(after) = left.checked_sub(taken) else {
                return false;
            };
            left = after;
        }
        true
    };
    tokio::time::timeout(FINISH_WITHIN, to_the_end)
        .await
        .unwrap_or(false)
}

/// `sql` with `binds`, then `params`, bound to its `$n` in that order.
pub(super) fn bound_query<'q>(
    sql: impl SqlSafeStr,
    binds: &'q [&'q str],
    params: &'q [QueryParam],
) -> Query<'q, Postgres, PgArguments> {
    let mut query = sqlx::query(sql).persistent(false);
    for bind in binds {
        query = query.bind(*bind);
    }
    for param in params {
        query = bind_param(query, param);
    }
    query
}

/// The types [`bound_query`] binds `binds` and `params` with, in its order:
/// a statement prepared with them takes those binds unchanged.
pub(super) fn bound_types(binds: &[&str], params: &[QueryParam]) -> Vec<PgTypeInfo> {
    let binds = binds.iter().map(|_| <&str as Type<Postgres>>::type_info());
    let params = params.iter().map(|param| match param {
        QueryParam::Null => UntypedNull::type_info(),
        QueryParam::Bool(_) => <bool as Type<Postgres>>::type_info(),
        QueryParam::Int(_) => <i64 as Type<Postgres>>::type_info(),
        QueryParam::Float(_) => <f64 as Type<Postgres>>::type_info(),
        QueryParam::Text(_) => <&str as Type<Postgres>>::type_info(),
        QueryParam::Json(_) => <Value as Type<Postgres>>::type_info(),
    });
    binds.chain(params).collect()
}

fn bind_param<'q>(
    query: Query<'q, Postgres, PgArguments>,
    param: &'q QueryParam,
) -> Query<'q, Postgres, PgArguments> {
    match param {
        QueryParam::Null => query.bind(UntypedNull),
        QueryParam::Bool(value) => query.bind(*value),
        QueryParam::Int(value) => query.bind(*value),
        QueryParam::Float(value) => query.bind(*value),
        QueryParam::Text(value) => query.bind(value.as_str()),
        QueryParam::Json(value) => query.bind(value),
    }
}

/// A NULL declared with type OID 0, "unspecified": the server infers the
/// type from the placeholder's use. Only a NULL may go untyped — it has no
/// bytes for the inferred type's binary input to misread.
struct UntypedNull;

impl Type<Postgres> for UntypedNull {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(0))
    }
}

impl Encode<'_, Postgres> for UntypedNull {
    fn encode_by_ref(&self, _buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Ok(IsNull::Yes)
    }
}

/// Bytes the row's cells occupy in the driver's buffer; SQL NULL has none.
fn wire_len(row: &PgRow) -> usize {
    (0..row.len())
        .filter_map(|idx| row.try_get_raw(idx).ok())
        .filter_map(|raw| raw.as_bytes().ok().map(<[u8]>::len))
        .sum()
}
