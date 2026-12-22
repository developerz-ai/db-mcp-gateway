//! `get_query_history`'s read of `audit_calls`.

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use super::super::stall::read;
use crate::audit::{HistoryCursor, HistoryEntry, HistoryPage, HistoryQuery, cap_history_sql};

/// One history page's SQL; `$digest` is either nothing or the digest
/// predicate, so each variant is a static string.
macro_rules! history_sql {
    ($digest:literal) => {
        concat!(
            "SELECT id, request_id, sql, sql_truncated, reason, outcome, elapsed_ms, row_count, \
                    rows_affected, occurred_at, \
                    encode(sql_sha256, 'hex') AS sql_sha256 \
             FROM audit_calls \
             WHERE user_sub = $1 AND server_name = $2 AND database_name = $3 \
               AND ($4::timestamptz IS NULL OR occurred_at >= $4::timestamptz) \
               AND ($5::timestamptz IS NULL OR (occurred_at, id) < ($5::timestamptz, $6::uuid)) \
               AND ($8::text IS NULL OR upstream_run_id = $8::text) ",
            $digest,
            "ORDER BY occurred_at DESC, id DESC \
             LIMIT $7"
        )
    };
}

const HISTORY_SQL: &str = history_sql!("");
/// The digest lookup. Its own statement, not an optional `($9 IS NULL OR …)`
/// predicate: a generic prepared plan cannot use an optional predicate as an
/// index condition, so the digest would only filter the caller's whole
/// history. Bind the decoded digest directly as `bytea` so the predicate
/// compares the indexed column with a parameter of the same type. The
/// real-DB regression checks the chosen generic plan uses the digest index.
pub const HISTORY_BY_DIGEST_SQL: &str = history_sql!("AND sql_sha256 = $9::bytea ");

/// Decode the caller's 64-hex-char digest into the 32 bytes `sql_sha256`
/// stores. `parse_sql_sha256` validates at the tool edge; this is the state
/// layer's own guard for direct callers, returning a typed error rather than
/// panicking on a bad pair.
fn decode_digest(digest: &str) -> Result<Vec<u8>, sqlx::Error> {
    let bytes = digest.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(sqlx::Error::Decode(
            "sql_sha256 must be 64 hex characters".into(),
        ));
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hex =
                std::str::from_utf8(pair).map_err(|err| sqlx::Error::Decode(Box::new(err)))?;
            u8::from_str_radix(hex, 16).map_err(|err| sqlx::Error::Decode(Box::new(err)))
        })
        .collect()
}

/// SECURITY-CRITICAL — used by `tools::get_query_history`. One page of the
/// caller's `audit_calls` rows for `(server, database)`, newest first, scoped
/// by the authenticated `user_sub` (never a client-supplied field) and, for a
/// service caller that claims one, its run id. Keyset
/// pagination on `(occurred_at, id)`: one extra row is fetched to learn
/// whether a next page exists. `audit_calls_history_idx` (migration 0011)
/// covers the WHERE and the ORDER BY; with a `sql_sha256` filter,
/// `audit_calls_history_sha_idx` (0027) seeks the stored digest (0026), so a
/// rare hash costs its matches, not the caller's whole history.
pub async fn select_user_history(
    pool: &PgPool,
    query: &HistoryQuery<'_>,
) -> Result<HistoryPage, sqlx::Error> {
    let (before_at, before_id) = match query.before {
        Some(cursor) => (Some(cursor.occurred_at), Some(cursor.id)),
        None => (None, None),
    };
    let digest = match query.sql_sha256 {
        Some(raw) => Some(decode_digest(raw)?),
        None => None,
    };
    let sql = match digest {
        Some(_) => HISTORY_BY_DIGEST_SQL,
        None => HISTORY_SQL,
    };
    let digest = digest.as_deref();
    // Explicit casts so the bind types are unambiguous when a value is NULL.
    let rows = read(pool, |mut conn| async move {
        let mut statement = sqlx::query(sql)
            .bind(query.user_sub)
            .bind(query.server)
            .bind(query.database)
            .bind(query.since)
            .bind(before_at)
            .bind(before_id)
            .bind(i64::from(query.limit) + 1)
            .bind(query.upstream_run_id);
        if let Some(digest) = digest {
            statement = statement.bind(digest);
        }
        statement.fetch_all(&mut *conn).await
    })
    .await?;

    let limit = usize::try_from(query.limit).unwrap_or(usize::MAX);
    let has_more = rows.len() > limit;
    let mut entries = Vec::with_capacity(rows.len().min(limit));
    let mut last = None;
    for row in rows.iter().take(limit) {
        let occurred_at: DateTime<Utc> = row.try_get("occurred_at")?;
        let id: Uuid = row.try_get("id")?;
        let (sql, cut_here) = cap_history_sql(row.try_get("sql")?);
        let cut_at_store: bool = row.try_get("sql_truncated")?;
        entries.push(HistoryEntry {
            request_id: row.try_get("request_id")?,
            sql,
            sql_truncated: cut_here || cut_at_store,
            sql_sha256: row.try_get("sql_sha256")?,
            reason: row.try_get("reason")?,
            occurred_at: occurred_at.to_rfc3339(),
            elapsed_ms: row.try_get("elapsed_ms")?,
            row_count: row.try_get("row_count")?,
            rows_affected: row.try_get("rows_affected")?,
            outcome: row.try_get("outcome")?,
        });
        last = Some(HistoryCursor { occurred_at, id });
    }
    Ok(HistoryPage {
        entries,
        next: if has_more { last } else { None },
    })
}
