//! `audit_call_intents` — phase one of the two-phase audit write. The reaper's
//! walk over what never got a completion is `super::reap`.

use serde_json::Value;
use sqlx::PgPool;

use super::super::stall::{execute_or_drop, fetch_or_drop, read};
use crate::audit::CallIntent;
use crate::exec::sql_guard::Access;

/// Insert one intent row. No `ON CONFLICT`: `request_id` is minted per
/// dispatch and a dispatch reaches the target at most once, so a duplicate
/// is a bug worth failing on.
/// `params` arrives already capped ([`crate::audit::cap_stored_params`]).
pub async fn insert_intent(
    pool: &PgPool,
    intent: &CallIntent<'_>,
    params: Option<&serde_json::Value>,
) -> Result<(), sqlx::Error> {
    insert_authorized_intent(pool, intent, params, None).await
}

pub(crate) async fn insert_authorized_intent(
    pool: &PgPool,
    intent: &CallIntent<'_>,
    params: Option<&serde_json::Value>,
    authorization: Option<(&serde_json::Value, &serde_json::Value)>,
) -> Result<(), sqlx::Error> {
    let (grants, version) = authorization.unzip();
    let (sql, sql_truncated) = match intent.sql.map(crate::audit::cap_stored_sql) {
        Some((sql, truncated)) => (Some(sql), truncated),
        None => (None, false),
    };
    let insert = sqlx::query(
        "INSERT INTO audit_call_intents \
         (request_id, user_sub, user_email, tool, server_name, database_name, db_type, access, \
          upstream_actor, upstream_run_id, sql, sql_truncated, reason, params, \
          authorization_grants, permissions_version) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)",
    )
    .bind(intent.request_id.to_string())
    .bind(intent.user_sub)
    .bind(intent.user_email)
    .bind(intent.tool)
    .bind(intent.server)
    .bind(intent.database)
    .bind(intent.db_type)
    .bind(access_label(intent.access))
    .bind(intent.upstream_actor)
    .bind(intent.upstream_run_id)
    .bind(sql)
    .bind(sql_truncated)
    .bind(intent.reason)
    .bind(params)
    .bind(grants)
    .bind(version);
    execute_or_drop(pool, insert).await
}

pub(crate) async fn insert_fence_decision(
    pool: &PgPool,
    request_id: uuid::Uuid,
    step: i32,
    grants: &serde_json::Value,
    version: &serde_json::Value,
) -> Result<(), sqlx::Error> {
    let insert = sqlx::query(
        "INSERT INTO audit_fence_decisions \
         (request_id, step, authorization_grants, permissions_version) VALUES ($1, $2, $3, $4) \
         ON CONFLICT (request_id, step) DO NOTHING",
    )
    .bind(request_id.to_string())
    .bind(step)
    .bind(grants)
    .bind(version);
    execute_or_drop(pool, insert).await
}

/// Of `request_ids`, the ones whose intent row belongs to `user_sub` on
/// `(server, database)`. Every call that reaches a target commits an intent
/// first, so this is the ownership check `db_activity` and `cancel_query`
/// apply before showing or touching another request. `run_id` narrows it to
/// the intents recorded under that upstream run (spec 14); `None` applies no
/// run filter.
pub async fn select_owned_request_ids(
    pool: &PgPool,
    user_sub: &str,
    server: &str,
    database: &str,
    request_ids: &[String],
    run_id: Option<&str>,
) -> Result<Vec<String>, sqlx::Error> {
    read(pool, |mut conn| async move {
        sqlx::query_scalar(
            "SELECT request_id FROM audit_call_intents \
             WHERE user_sub = $1 AND server_name = $2 AND database_name = $3 \
               AND request_id = ANY($4) \
               AND ($5::text IS NULL OR upstream_run_id = $5)",
        )
        .bind(user_sub)
        .bind(server)
        .bind(database)
        .bind(request_ids)
        .bind(run_id)
        .fetch_all(&mut *conn)
        .await
    })
    .await
}

/// The access the intent of `request_id` recorded; `None` when the dispatch
/// never committed one (it stopped before reaching the target).
pub async fn select_intent_access(
    pool: &PgPool,
    request_id: &str,
) -> Result<Option<Access>, sqlx::Error> {
    Ok(select_intent_details(pool, request_id)
        .await?
        .map(|intent| intent.access))
}

#[derive(Debug)]
pub(crate) struct IntentDetails {
    pub(crate) access: Access,
    pub(crate) authorization: Option<(Value, Value)>,
}

pub(crate) async fn select_intent_details(
    pool: &PgPool,
    request_id: &str,
) -> Result<Option<IntentDetails>, sqlx::Error> {
    let read = sqlx::query_as::<_, (String, Option<Value>, Option<Value>)>(
        "SELECT access, authorization_grants, permissions_version \
         FROM audit_call_intents WHERE request_id = $1",
    )
    .bind(request_id);
    let Some((label, grants, version)) = fetch_or_drop(pool, read).await? else {
        return Ok(None);
    };
    let access = match label.as_str() {
        "read" => Access::ReadOnly,
        "write" => Access::ReadWrite,
        other => {
            return Err(sqlx::Error::Decode(
                format!("unknown intent access `{other}`").into(),
            ));
        }
    };
    Ok(Some(IntentDetails {
        access,
        authorization: grants.zip(version),
    }))
}

fn access_label(access: Access) -> &'static str {
    match access {
        Access::ReadOnly => "read",
        Access::ReadWrite => "write",
    }
}
