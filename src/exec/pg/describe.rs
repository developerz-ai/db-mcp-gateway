//! What a read returns, asked before it runs (#382). The statement is
//! prepared — Parse/Describe over the extended protocol, which never
//! executes it — with the types its params will be bound with, so `SELECT
//! $1 AS v` is described as the read will run. It is the unnamed statement
//! (see `config`): nothing outlives the call for a pooler to hand to another
//! caller. Running it parses it again: one round trip and one Parse more
//! than without this, and one catalog lookup per connection and newly seen
//! table. A statement the gateway built is not asked about ([`Shape::Known`]).
//! The run takes nothing from the described statement but the choice
//! of text, so whatever the driver sends in between cannot disturb it.
//!
//! The description decides whether a column the driver cannot take needs
//! the text cast (see [`recast`]), so the statement that runs is the one
//! that answers: a read never runs twice, and its side effects (a volatile
//! function) never repeat. It also names a zero-row read's columns (#136).

use sqlx::postgres::{PgStatement, PgTypeInfo};
use sqlx::{Column, Either, Executor, Postgres, SqlSafeStr, Statement, Transaction, TypeInfo};

use super::super::adapter::ExecError;
use super::super::query::{ExecQuery, QueryParam};
use super::decode::ColumnDecoder;
use super::error::{Origin, classify};
use super::params::{Asked, Param, bound_types};
use super::recast;

/// What is known of a read's columns before it runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shape {
    /// The caller chose them: described first.
    Asked,
    /// A statement the gateway built over the catalog, or `EXPLAIN`: only
    /// types the driver takes, none of them `money`. It just runs.
    Known,
}

/// The statement a read runs and what it returns.
pub(super) struct Described {
    /// The text-cast wrapper to run instead of the caller's statement.
    pub(super) recast: Option<String>,
    /// Whether a column holds `money`, whose scale is the session's.
    pub(super) money: bool,
    pub(super) columns: Vec<String>,
    /// The server's type name per column (`int4`, `text`, …).
    pub(super) column_types: Vec<String>,
}

/// `params` of `query` as they are bound: each array of NULLs or of nothing
/// with the type of what it is compared with, so that an empty list of ids is
/// one of ids. An array has to say of what type it is, and a NULL in its place
/// would not do: `<> ALL` of an empty one holds for every row. One round trip,
/// only when there is such an array.
pub(super) async fn typed<'a>(
    tx: &mut Transaction<'_, Postgres>,
    query: &ExecQuery<'_>,
    params: &[Asked<'a>],
) -> Result<Vec<Param<'a>>, sqlx::Error> {
    if !params.iter().any(|param| matches!(param, Asked::Nulls(_))) {
        return Ok(untaken(params));
    }
    // For one with no type Postgres answers which it takes.
    let asked = params.iter().map(|param| match param {
        Asked::Nulls(_) => Param::Plain(&QueryParam::Null),
        other => other.bound(None),
    });
    let types = bound_types(query.binds, &asked.collect::<Vec<_>>());
    let statement = prepare(tx, query.sql, &types).await?;
    let taken = match statement.parameters() {
        Some(Either::Left(types)) => types,
        _ => &[],
    };
    let numbered = params.iter().zip(query.binds.len()..);
    let bound = numbered.map(|(param, at)| param.bound(taken.get(at)));
    Ok(bound.collect())
}

fn untaken<'a>(params: &[Asked<'a>]) -> Vec<Param<'a>> {
    params.iter().map(|param| param.bound(None)).collect()
}

/// [`typed`] of the statement that runs. What Postgres has against it is the
/// answer to it.
pub(super) async fn typed_to_run<'a>(
    tx: &mut Transaction<'_, Postgres>,
    query: &ExecQuery<'_>,
    params: &[Asked<'a>],
    origin: &Origin<'_>,
) -> Result<Vec<Param<'a>>, ExecError> {
    match typed(tx, query, params).await {
        Ok(typed) => Ok(typed),
        Err(err) => match classify(err, origin, query.sql) {
            // A type the driver cannot look up: `describe_read` sees to it.
            ExecError::Sql => Ok(untaken(params)),
            refused => Err(refused),
        },
    }
}

/// Describe `query`, a read, and decide the statement to run. A statement
/// that does not prepare is the read's answer, as if it had run.
pub(super) async fn describe_read(
    tx: &mut Transaction<'_, Postgres>,
    query: &ExecQuery<'_>,
    params: &[Param<'_>],
    origin: &Origin<'_>,
) -> Result<Described, ExecError> {
    let types = bound_types(query.binds, params);
    let statement = match prepare(tx, query.sql, &types).await {
        Ok(statement) => statement,
        // A type the driver cannot look up fails here, after Parse and
        // before anything ran; the server's own refusals stand.
        Err(err) => {
            let refused = classify(err, origin, query.sql);
            if !matches!(refused, ExecError::Sql) {
                return Err(refused);
            }
            return match fallback_wrapper(tx, query, params).await {
                Ok(Some(wrapper)) => described_recast(tx, wrapper, &types, origin).await,
                Ok(None) => Err(refused),
                // The fallback's own timeout, cancel, lost connection or
                // refusal of the caller's statement says more than the
                // driver's opaque lookup failure.
                Err(err) => match unpositioned(classify(err, origin, "")) {
                    ExecError::Sql => Err(refused),
                    own => Err(own),
                },
            };
        }
    };
    let columns: Vec<(String, u32)> = statement
        .columns()
        .iter()
        .map(|c| {
            (
                c.name().to_string(),
                c.type_info().oid().map_or(0, |oid| oid.0),
            )
        })
        .collect();
    // Only a type this gateway cannot render may lack a binary form; every
    // other read skips the catalog lookup.
    let renderable = statement.columns().iter().all(|c| {
        !matches!(
            ColumnDecoder::for_type(c.type_info(), 0),
            ColumnDecoder::Unsupported(_)
        )
    });
    if renderable {
        return Ok(described(None, &statement));
    }
    match recast::text_cast_sql(tx, query, params, &columns).await {
        Ok(None) => Ok(described(None, &statement)),
        Ok(Some(wrapper)) => described_recast(tx, wrapper, &types, origin).await,
        Err(err) => Err(unpositioned(classify(err, origin, ""))),
    }
}

/// The text-cast wrapper of a read the driver cannot describe, or `None`
/// when no column of it needs the cast.
async fn fallback_wrapper(
    tx: &mut Transaction<'_, Postgres>,
    query: &ExecQuery<'_>,
    params: &[Param<'_>],
) -> Result<Option<String>, sqlx::Error> {
    let columns = recast::row_description(tx, query, params).await?;
    recast::text_cast_sql(tx, query, params, &columns).await
}

async fn described_recast(
    tx: &mut Transaction<'_, Postgres>,
    wrapper: String,
    types: &[PgTypeInfo],
    origin: &Origin<'_>,
) -> Result<Described, ExecError> {
    match prepare(tx, &wrapper, types).await {
        Ok(statement) => Ok(described(Some(wrapper), &statement)),
        Err(err) => Err(unpositioned(classify(err, origin, &wrapper))),
    }
}

async fn prepare(
    tx: &mut Transaction<'_, Postgres>,
    sql: &str,
    types: &[PgTypeInfo],
) -> Result<PgStatement, sqlx::Error> {
    let sql = sqlx::AssertSqlSafe(sql.to_owned()).into_sql_str();
    (&mut **tx).prepare_with(sql, types).await
}

fn described(recast: Option<String>, statement: &PgStatement) -> Described {
    let money = statement
        .columns()
        .iter()
        .any(|c| ColumnDecoder::for_type(c.type_info(), 0).reads_money());
    let (columns, column_types) = statement
        .columns()
        .iter()
        .map(|c| (c.name().to_string(), c.type_info().name().to_string()))
        .unzip();
    Described {
        recast,
        money,
        columns,
        column_types,
    }
}

/// A position into a statement the gateway built points at nothing the
/// caller wrote.
fn unpositioned(err: ExecError) -> ExecError {
    match err {
        ExecError::Rejected(rejection) => ExecError::Rejected(rejection.with_position(None)),
        other => other,
    }
}
