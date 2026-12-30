//! `permissions_grants.expires_at` (pg `0023`, mysql `0007`): the column is
//! there and nullable on both stores after boot migrations, existing rows
//! stay non-expiring, and both repos carry it to the resolver, which passes
//! over what has expired.

use chrono::{Duration, SubsecRound, Utc};
use db_mcp_gateway::authz::{LoadError, load_db_grants_for};
use db_mcp_gateway::state::permissions::mysql::MysqlPermissionsRepo;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    GrantAction, GrantTarget, PermissionsRepo, PermissionsSeed,
};
use serde_json::json;
use uuid::Uuid;

use crate::common::cleanup::delete_permissions_user;
use crate::common::env::{mysql_pool, state_pool};

fn sub(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

async fn seed_and_read<R: PermissionsSeed>(repo: &R, user_sub: &str) -> Uuid {
    let user = repo
        .upsert_user(user_sub, "e@example.com", &[])
        .await
        .expect("user");
    let grant = repo
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: "prod".into(),
            },
            GrantAction::QueryRead,
            json!({}),
        )
        .await
        .expect("grant");
    assert_eq!(
        grant.expires_at, None,
        "a grant without expiry never expires"
    );
    let live = repo.live_grants_for_sub(user_sub).await.expect("live");
    assert_eq!(live[0].expires_at, None);
    grant.id
}

/// A grant with a row limit of 5, and one whose constraints nobody can read:
/// its id. While that one lives the load fails, and so does every call.
async fn seed_unreadable<R: PermissionsSeed>(repo: &R, user_sub: &str) -> Uuid {
    let user = repo.upsert_user(user_sub, "e@example.com", &[]).await;
    let user = user.expect("user").id;
    let mut unreadable = None;
    for pattern in ["TASK-[0-9]+", "[invalid-pattern"] {
        let server = "prod".into();
        let target = GrantTarget::Wildcard { server };
        let constraints = json!({ "row_limit": 5, "reason_pattern": pattern });
        let grant = repo.create_grant(user, target, GrantAction::QueryRead, constraints);
        unreadable = Some(grant.await.expect("grant").id);
    }
    let unreadable = unreadable.expect("seeded");
    let loaded = load_db_grants_for(repo, user_sub).await;
    assert!(
        matches!(loaded, Err(LoadError::DecodeConstraints { grant_id, .. }) if grant_id == unreadable),
        "{loaded:?}"
    );
    unreadable
}

/// From its expiry on the grant neither allows nor refuses: the row limits of
/// the grants the subject is left with.
async fn row_limits<R: PermissionsRepo>(repo: &R, user_sub: &str) -> Vec<Option<u32>> {
    let rows = repo.live_grants_for_sub(user_sub).await.expect("rows");
    assert_eq!(rows.len(), 2, "the store still answers with both");
    let grants = load_db_grants_for(repo, user_sub).await.expect("loads");
    let [grant] = grants.as_slice() else { panic!("one readable grant remains") };
    let [pattern] = grant.constraints.reason_patterns.as_slice() else { panic!("one pattern persists") };
    assert_eq!(pattern.source(), "TASK-[0-9]+");
    grants.iter().map(|g| g.constraints.row_limit).collect()
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn pg_an_expired_grant_nobody_can_read_decides_nothing() {
    let pool = state_pool().await;
    let repo = PgPermissionsRepo::new(pool.clone());
    let user_sub = sub("exp-unreadable-pg");
    let id = seed_unreadable(&repo, &user_sub).await;
    sqlx::query("UPDATE permissions_grants SET expires_at = $1 WHERE id = $2")
        .bind(Utc::now() - Duration::seconds(1))
        .bind(id)
        .execute(&pool)
        .await
        .expect("expire");
    let left = row_limits(&repo, &user_sub).await;

    sqlx::query(
        "DELETE FROM permissions_grants \
         WHERE user_id IN (SELECT id FROM permissions_users WHERE user_sub = $1)",
    )
    .bind(&user_sub)
    .execute(&pool)
    .await
    .expect("cleanup grants");
    delete_permissions_user(&pool, &user_sub).await;
    assert_eq!(left, [Some(5)]);
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_an_expired_grant_nobody_can_read_decides_nothing() {
    let pool = mysql_pool().await;
    let repo = MysqlPermissionsRepo::new(pool.clone());
    let user_sub = sub("exp-unreadable-my");
    let id = seed_unreadable(&repo, &user_sub).await;
    sqlx::query("UPDATE permissions_grants SET expires_at = ? WHERE id = ?")
        .bind(Utc::now() - Duration::seconds(1))
        .bind(id.to_string())
        .execute(&pool)
        .await
        .expect("expire");
    let left = row_limits(&repo, &user_sub).await;

    for statement in [
        "DELETE FROM permissions_grants \
         WHERE user_id IN (SELECT id FROM permissions_users WHERE user_sub = ?)",
        "DELETE FROM permissions_users WHERE user_sub = ?",
    ] {
        let done = sqlx::query(statement).bind(&user_sub).execute(&pool).await;
        done.expect("cleanup");
    }
    assert_eq!(left, [Some(5)]);
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn pg_expires_at_is_nullable_and_reaches_the_resolver() {
    let pool = state_pool().await;
    let nullable: String = sqlx::query_scalar(
        "SELECT is_nullable FROM information_schema.columns \
         WHERE table_name = 'permissions_grants' AND column_name = 'expires_at'",
    )
    .fetch_one(&pool)
    .await
    .expect("0023 applied");
    assert_eq!(nullable, "YES");

    let repo = PgPermissionsRepo::new(pool.clone());
    let user_sub = sub("exp-pg");
    let id = seed_and_read(&repo, &user_sub).await;
    let at = (Utc::now() + Duration::hours(1)).trunc_subsecs(6);
    sqlx::query("UPDATE permissions_grants SET expires_at = $1 WHERE id = $2")
        .bind(at)
        .bind(id)
        .execute(&pool)
        .await
        .expect("set expiry");
    let live = repo.live_grants_for_sub(&user_sub).await.expect("live");
    assert_eq!(live[0].expires_at, Some(at));
    assert_eq!(
        repo.get_grant(id)
            .await
            .expect("get")
            .expect("row")
            .expires_at,
        Some(at)
    );

    sqlx::query("DELETE FROM permissions_grants WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("cleanup grant");
    delete_permissions_user(&pool, &user_sub).await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_expires_at_is_nullable_and_reaches_the_resolver() {
    let pool = mysql_pool().await;
    let nullable: String = sqlx::query_scalar(
        "SELECT IS_NULLABLE FROM information_schema.columns \
         WHERE table_schema = DATABASE() AND table_name = 'permissions_grants' \
           AND column_name = 'expires_at'",
    )
    .fetch_one(&pool)
    .await
    .expect("0007 applied");
    assert_eq!(nullable, "YES");

    let repo = MysqlPermissionsRepo::new(pool.clone());
    let user_sub = sub("exp-my");
    let id = seed_and_read(&repo, &user_sub).await;
    let at = (Utc::now() + Duration::hours(1)).trunc_subsecs(6);
    sqlx::query("UPDATE permissions_grants SET expires_at = ? WHERE id = ?")
        .bind(at)
        .bind(id.to_string())
        .execute(&pool)
        .await
        .expect("set expiry");
    let live = repo.live_grants_for_sub(&user_sub).await.expect("live");
    assert_eq!(live[0].expires_at, Some(at));

    // Past MySQL's TIMESTAMP range (2038-01-19): the column is DATETIME(6),
    // read back as UTC, as Postgres keeps any date.
    let far = chrono::DateTime::parse_from_rfc3339("2040-06-01T12:00:00.123456Z")
        .expect("timestamp")
        .with_timezone(&Utc);
    sqlx::query("UPDATE permissions_grants SET expires_at = ? WHERE id = ?")
        .bind(far)
        .bind(id.to_string())
        .execute(&pool)
        .await
        .expect("an expiry after 2038 is stored");
    let live = repo.live_grants_for_sub(&user_sub).await.expect("live");
    assert_eq!(live[0].expires_at, Some(far));

    sqlx::query("DELETE FROM permissions_grants WHERE id = ?")
        .bind(id.to_string())
        .execute(&pool)
        .await
        .expect("cleanup grant");
    sqlx::query("DELETE FROM permissions_users WHERE user_sub = ?")
        .bind(&user_sub)
        .execute(&pool)
        .await
        .expect("cleanup user");
}
