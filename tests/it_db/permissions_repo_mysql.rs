//! Mysql parity tests for [`PermissionsRepo`] (#59).
//!
//! Mirrors `tests/it_db/permissions_repo_real_db.rs` against the
//! `permissions-mysql` service from `docker-compose.dev.yml`. The trait
//! contract is what's tested — the same assertions pass on either
//! backend, validating that callers don't need to know which is in use.

use crate::common::env::mysql_pool;
use db_mcp_gateway::authz::{LoadError, load_db_grants_for};
use db_mcp_gateway::state::permissions::mysql::MysqlPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    DbType, GrantAction, GrantTarget, Page, PermissionsRepo, PermissionsSeed,
};
use serde_json::json;
use sqlx::MySqlPool;
use uuid::Uuid;

/// Page wide enough that a presence/absence assertion is really asking "is
/// this row in the table at all".
///
/// Mirrors `wide_page()` in `tests/it_db/permissions_repo_real_db.rs`. Listings are
/// ordered by `created_at` ascending, so the row a test just created is the
/// *last* one — exactly the row a narrow page drops once a dev DB accumulates
/// more than `Page::DEFAULT_LIMIT` rows across runs. These tests are not about
/// pagination; the ones that are pass an explicit `Page::new(..)`.
fn wide_page() -> Page {
    Page::new(Some(Page::MAX_LIMIT), None)
}

async fn repo() -> MysqlPermissionsRepo {
    MysqlPermissionsRepo::new(mysql_pool().await)
}

fn unique_sub(prefix: &str) -> String {
    format!("{prefix}-{}", Uuid::new_v4().simple())
}

/// `id`s that `sql` selects for `key` — a plain consistent read, no locks.
async fn ids(pool: &MySqlPool, sql: &str, key: &str) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(key)
        .fetch_all(pool)
        .await
        .expect("cleanup id lookup")
}

/// Delete `table` rows one primary key at a time. A predicate delete is the
/// deadlock this avoids: no index leads with `server`, so `DELETE ... WHERE
/// server = ?` scanned and X-locked every database row — sibling tests'
/// included — while their concurrent grant INSERTs held the FK S-lock on
/// one of those rows and waited on the delete's own FK gap lock.
async fn delete_by_id(pool: &MySqlPool, table: &str, ids: &[String]) {
    let sql = format!("DELETE FROM {table} WHERE id = ?");
    for id in ids {
        sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .execute(pool)
            .await
            .unwrap_or_else(|err| panic!("cleanup {table} {id}: {err}"));
    }
}

/// Grant ids pointing at any of `parents` through `column`.
async fn grant_ids(pool: &MySqlPool, column: &str, parents: &[String]) -> Vec<String> {
    let sql = format!("SELECT id FROM permissions_grants WHERE {column} = ?");
    let mut found = Vec::new();
    for parent in parents {
        found.extend(ids(pool, &sql, parent).await);
    }
    found
}

/// Hard-delete a seeded user plus every grant that touches them. Same rationale
/// as `cleanup_user` in the pg suite: the shared dev DB otherwise accumulates
/// rows across reruns, and the partial-uniqueness emulation lets soft-deleted
/// rows linger and inflate the table. Panics on failure so a cleanup failure
/// fails the test loudly instead of silently leaking rows — pg does the same.
async fn cleanup_user(pool: &MySqlPool, user_sub: &str) {
    let users = ids(
        pool,
        "SELECT id FROM permissions_users WHERE user_sub = ?",
        user_sub,
    )
    .await;
    let grants = grant_ids(pool, "user_id", &users).await;
    delete_by_id(pool, "permissions_grants", &grants).await;
    delete_by_id(pool, "permissions_users", &users).await;
}

/// Companion for `cleanup_user` — deletes everything a test seeded on a
/// per-test-unique `server` name (grants first for the FK, then the databases
/// themselves).
async fn cleanup_server(pool: &MySqlPool, server: &str) {
    let databases = ids(
        pool,
        "SELECT id FROM permissions_databases WHERE server = ?",
        server,
    )
    .await;
    let grants = grant_ids(pool, "database_id", &databases).await;
    delete_by_id(pool, "permissions_grants", &grants).await;
    delete_by_id(pool, "permissions_databases", &databases).await;
}

/// Upsert + get-by-sub round-trip. Same contract as pg: the row exists
/// after upsert, the fields match what we sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn upsert_then_get_by_sub_roundtrips() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-upsert");
    let user = r
        .upsert_user(&sub, "a@example.com", &["engineers".to_string()])
        .await
        .expect("upsert ok");
    assert_eq!(user.user_sub, sub);
    assert_eq!(user.user_email, "a@example.com");
    assert_eq!(user.groups, vec!["engineers".to_string()]);

    let fetched = r.get_user_by_sub(&sub).await.expect("get ok");
    assert_eq!(fetched.map(|u| u.user_sub), Some(sub.clone()));
    cleanup_user(&pool, &sub).await;
}

/// Upsert on a live row updates in place (same id). Soft-deleted row +
/// new upsert mints a fresh id — the prior row stays as audit trail.
#[tokio::test]
#[serial_test::parallel(world)]
async fn upsert_on_live_updates_in_place() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-update");
    let first = r
        .upsert_user(&sub, "a@example.com", &["g1".to_string()])
        .await
        .expect("first upsert");
    let second = r
        .upsert_user(
            &sub,
            "a-changed@example.com",
            &["g1".to_string(), "g2".to_string()],
        )
        .await
        .expect("second upsert");
    assert_eq!(first.id, second.id, "live upsert keeps the same id");
    assert_eq!(second.user_email, "a-changed@example.com");
    assert_eq!(second.groups.len(), 2);
    cleanup_user(&pool, &sub).await;
}

/// Soft delete + re-upsert mints a new id (partial-uniqueness emulation).
#[tokio::test]
#[serial_test::parallel(world)]
async fn soft_delete_then_reupsert_mints_new_id() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-reup");
    let first = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("first upsert");
    let deleted = r.soft_delete_user(first.id).await.expect("delete ok");
    assert!(deleted);

    let second = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("second upsert");
    assert_ne!(first.id, second.id, "post-delete upsert mints fresh id");
    cleanup_user(&pool, &sub).await;
}

/// Create database + create grant for that database + list grants for
/// the user returns the grant we created. The headline resolver path.
#[tokio::test]
#[serial_test::parallel(world)]
async fn create_grant_then_list_for_user() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-grant");
    let user = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("user upsert");

    // Use a unique server name per test run so concurrent tests don't
    // collide on the live-uniqueness constraint.
    let db_label = format!("appdb-{}", Uuid::new_v4().simple());
    let db = r
        .create_database(&db_label, "app", DbType::Postgres)
        .await
        .expect("db create");

    let grant = r
        .create_grant(
            user.id,
            GrantTarget::Specific { database_id: db.id },
            GrantAction::QueryRead,
            json!({ "row_limit": 1000 }),
        )
        .await
        .expect("grant create");

    let grants = r.list_grants_for_user(user.id).await.expect("list ok");
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].id, grant.id);
    assert_eq!(grants[0].action, GrantAction::QueryRead);
    match &grants[0].target {
        GrantTarget::Specific { database_id } => assert_eq!(*database_id, db.id),
        other => panic!("expected Specific, got {other:?}"),
    }
    cleanup_user(&pool, &sub).await;
    cleanup_server(&pool, &db_label).await;
}

/// Wildcard target round-trip — the XOR check on the storage side AND
/// the type-side mapping both accept the `Wildcard { server }` shape.
#[tokio::test]
#[serial_test::parallel(world)]
async fn create_wildcard_grant_roundtrips() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-wild");
    let user = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("user upsert");

    let grant = r
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: "prod".to_string(),
            },
            GrantAction::SchemaRead,
            json!({}),
        )
        .await
        .expect("wildcard grant create");

    let fetched = r
        .get_grant(grant.id)
        .await
        .expect("get ok")
        .expect("grant exists");
    match fetched.target {
        GrantTarget::Wildcard { server } => assert_eq!(server, "prod"),
        other => panic!("expected Wildcard, got {other:?}"),
    }
    cleanup_user(&pool, &sub).await;
}

/// Revoke a grant; `list_grants_for_user` no longer returns it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn revoke_grant_hides_it_from_user_listing() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-revoke");
    let user = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("user upsert");
    let grant = r
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: "staging".to_string(),
            },
            GrantAction::QueryRead,
            json!({}),
        )
        .await
        .expect("grant create");

    let revoked = r.revoke_grant(grant.id).await.expect("revoke ok");
    assert!(revoked);

    let live = r.list_grants_for_user(user.id).await.expect("list ok");
    assert!(
        !live.iter().any(|g| g.id == grant.id),
        "revoked grant must not appear in live listing"
    );
    cleanup_user(&pool, &sub).await;
}

/// A revoked grant is invisible to `get_grant` too, not just the listings —
/// the admin read-before-write contract treats revoked as gone.
#[tokio::test]
#[serial_test::parallel(world)]
async fn revoke_grant_hides_it_from_get() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-getrevoke");
    let user = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("user upsert");
    let grant = r
        .create_grant(
            user.id,
            GrantTarget::Wildcard {
                server: format!("srv-{}", Uuid::new_v4().simple()),
            },
            GrantAction::QueryRead,
            json!({}),
        )
        .await
        .expect("grant create");

    assert!(r.get_grant(grant.id).await.expect("get ok").is_some());
    assert!(r.revoke_grant(grant.id).await.expect("revoke ok"));
    assert!(
        r.get_grant(grant.id).await.expect("get ok").is_none(),
        "revoked grant must not be returned by get_grant"
    );
    cleanup_user(&pool, &sub).await;
}

/// `list_grants(_, Some(db))` returns only `Specific` grants on that database:
/// wildcard grants carry no `database_id` so the filter excludes them, and
/// revoked rows drop out entirely.
#[tokio::test]
#[serial_test::parallel(world)]
async fn list_grants_database_filter_excludes_wildcards_and_revoked() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-listfilter");
    let user = r
        .upsert_user(&sub, "a@example.com", &[])
        .await
        .expect("user upsert");

    let db_label = format!("appdb-{}", Uuid::new_v4().simple());
    let db = r
        .create_database(&db_label, "app", DbType::Postgres)
        .await
        .expect("db create");

    let specific = r
        .create_grant(
            user.id,
            GrantTarget::Specific { database_id: db.id },
            GrantAction::QueryRead,
            json!({}),
        )
        .await
        .expect("specific grant");

    // Wildcard grant on a server — shares no `database_id` column.
    r.create_grant(
        user.id,
        GrantTarget::Wildcard {
            server: format!("srv-{}", Uuid::new_v4().simple()),
        },
        GrantAction::SchemaRead,
        json!({}),
    )
    .await
    .expect("wildcard grant");

    let filtered = r
        .list_grants(Some(user.id), Some(db.id), Page::default())
        .await
        .expect("list ok");
    assert_eq!(
        filtered.len(),
        1,
        "database_id filter must exclude wildcard grants"
    );
    assert_eq!(filtered[0].id, specific.id);

    // Revoking the specific grant empties the filtered listing (live rows only).
    assert!(r.revoke_grant(specific.id).await.expect("revoke ok"));
    let after = r
        .list_grants(Some(user.id), Some(db.id), Page::default())
        .await
        .expect("list ok");
    assert!(
        after.is_empty(),
        "revoked grant must not appear in list_grants"
    );
    cleanup_user(&pool, &sub).await;
    cleanup_server(&pool, &db_label).await;
}

/// Parity with pg's `get_user_by_sub_skips_soft_deleted`. Soft delete must
/// hide the row from both single-row lookup and the listing, and a second
/// delete must be a no-op.
#[tokio::test]
#[serial_test::parallel(world)]
async fn get_user_by_sub_skips_soft_deleted() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-getsoft");
    let user = r
        .upsert_user(&sub, "x@example.com", &[])
        .await
        .expect("create");

    assert!(
        r.get_user_by_sub(&sub).await.expect("get").is_some(),
        "live user should be found"
    );
    let before = r.list_users(wide_page()).await.expect("list before");
    assert!(before.iter().any(|u| u.id == user.id));

    assert!(
        r.soft_delete_user(user.id).await.expect("delete"),
        "delete should hit one row"
    );
    assert!(
        r.get_user_by_sub(&sub).await.expect("get").is_none(),
        "soft-deleted user must not surface"
    );
    let after = r.list_users(wide_page()).await.expect("list after");
    assert!(!after.iter().any(|u| u.id == user.id));
    assert!(
        !r.soft_delete_user(user.id).await.expect("redelete"),
        "second delete should affect 0 rows"
    );
    cleanup_user(&pool, &sub).await;
}

/// Parity with pg's `database_crud_and_list_filters_soft_deleted`. Also the
/// query behind `permissions_databases_server_db_name_live_idx`: the loader
/// reads the live-database listing on every permissions-cache miss.
#[tokio::test]
#[serial_test::parallel(world)]
async fn database_crud_and_list_filters_soft_deleted() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let server = format!("mysql-dbcrud-{}", Uuid::new_v4().simple());

    let pg_db = r
        .create_database(&server, "app", DbType::Postgres)
        .await
        .expect("create pg");
    let mysql_db = r
        .create_database(&server, "warehouse", DbType::Mysql)
        .await
        .expect("create mysql");
    assert_eq!(pg_db.db_type, DbType::Postgres);
    assert_eq!(mysql_db.db_type, DbType::Mysql);

    let listed = r.list_databases(wide_page()).await.expect("list");
    assert!(listed.iter().any(|d| d.id == pg_db.id));
    assert!(listed.iter().any(|d| d.id == mysql_db.id));

    let renamed = r
        .update_database(mysql_db.id, None, Some("warehouse-v2"), None)
        .await
        .expect("update")
        .expect("row exists");
    assert_eq!(renamed.db_name, "warehouse-v2");
    assert_eq!(renamed.server, server, "unset PATCH fields stay put");
    assert_eq!(renamed.db_type, DbType::Mysql);

    assert!(r.soft_delete_database(pg_db.id).await.expect("del"));
    let after = r.list_databases(wide_page()).await.expect("list2");
    assert!(
        !after.iter().any(|d| d.id == pg_db.id),
        "soft-deleted db must drop from list"
    );
    assert!(
        r.get_database(pg_db.id).await.expect("get").is_none(),
        "soft-deleted db must not be fetchable"
    );
    assert!(
        !r.soft_delete_database(pg_db.id).await.expect("redel"),
        "second delete should affect 0 rows"
    );
    cleanup_server(&pool, &server).await;
}

/// Parity with pg's `list_users_honours_limit_and_offset`. `Page::new(limit,
/// offset)` must actually bound and shift the window on the mysql backend too;
/// asserted against a wide-page baseline so sibling tests in the shared DB
/// can't make it flaky.
#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_list_users_honours_limit_and_offset() {
    let p = mysql_pool().await;
    let r = MysqlPermissionsRepo::new(p.clone());
    // Retain the seeded subs for cleanup after assertions.
    let mut seeded_subs = Vec::with_capacity(3);
    for _ in 0..3 {
        let sub = unique_sub("mysql-page");
        r.upsert_user(&sub, "page@example.com", &[])
            .await
            .expect("seed user");
        seeded_subs.push(sub);
    }

    let wide = Page::new(Some(Page::MAX_LIMIT), None);
    let baseline = r.list_users(wide).await.expect("baseline");
    assert!(baseline.len() >= 3, "seeded at least three users");

    let first_two = r
        .list_users(Page::new(Some(2), None))
        .await
        .expect("limited");
    assert_eq!(first_two.len(), 2, "limit must bound the row count");
    assert_eq!(
        first_two.iter().map(|u| u.id).collect::<Vec<_>>(),
        baseline.iter().take(2).map(|u| u.id).collect::<Vec<_>>(),
        "first page must be the head of the full ordering"
    );

    let shifted = r
        .list_users(Page::new(Some(2), Some(1)))
        .await
        .expect("offset");
    assert_eq!(
        shifted.iter().map(|u| u.id).collect::<Vec<_>>(),
        baseline
            .iter()
            .skip(1)
            .take(2)
            .map(|u| u.id)
            .collect::<Vec<_>>(),
        "offset must shift the window by exactly that many rows"
    );

    for sub in &seeded_subs {
        cleanup_user(&p, sub).await;
    }
}

/// Parity with pg's `paging_covers_every_row_without_duplicates`. Walking the
/// full listing in windows must visit every seeded row without ever returning
/// the same id twice — the property a non-deterministic tiebreak on the mysql
/// `ORDER BY` would silently break.
///
/// The walk itself runs inside a `REPEATABLE READ` transaction so a concurrent
/// sibling test's hard-delete of a row *earlier* in the `created_at` order
/// can't shift the OFFSET window under us and stride over one of ours between
/// pages — the exact class of flake that made this test fail on CI, where a
/// seeded row went missing mid-walk. Mysql forbids `SET TRANSACTION` inside
/// an open txn, so we acquire a connection, set the level on it, then begin
/// on the same connection. SQL mirrors `MysqlPermissionsRepo::list_users`
/// verbatim — the contract under test is the query shape and its ORDER BY
/// tiebreak, not the pool-vs-connection dispatch.
#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_paging_covers_every_row_without_duplicates() {
    use sqlx::Connection;

    let p = mysql_pool().await;
    let r = MysqlPermissionsRepo::new(p.clone());
    let mut seeded = Vec::new();
    let mut seeded_subs = Vec::new();
    for _ in 0..3 {
        let sub = unique_sub("mysql-cover");
        let user = r
            .upsert_user(&sub, "c@example.com", &[])
            .await
            .expect("seed user");
        seeded.push(user.id);
        seeded_subs.push(sub);
    }

    let mut conn = p.acquire().await.expect("acquire walk conn");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .execute(&mut *conn)
        .await
        .expect("set repeatable read");
    let mut tx = conn.begin().await.expect("begin walk txn");
    let mut walked: Vec<Uuid> = Vec::new();
    let mut offset = 0i64;
    loop {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM permissions_users \
             WHERE deleted_at IS NULL \
             ORDER BY created_at, id \
             LIMIT ? OFFSET ?",
        )
        .bind(2_i64)
        .bind(offset)
        .fetch_all(&mut *tx)
        .await
        .expect("page");
        if ids.is_empty() {
            break;
        }
        assert!(ids.len() <= 2, "page overran its limit");
        for id in ids {
            walked.push(Uuid::parse_str(&id).expect("parse uuid"));
        }
        offset += 2;
    }
    tx.commit().await.expect("commit walk txn");
    drop(conn);

    let mut unique = walked.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        walked.len(),
        "a row was returned on more than one page"
    );
    for id in &seeded {
        assert!(
            walked.contains(id),
            "seeded user {id} was skipped by the page walk"
        );
    }

    // The walk above issues raw SQL so every page shares one snapshot. That is
    // what fixed the mid-walk flake, but it also means the walk no longer
    // exercises `PermissionsRepo::list_users` — and the `created_at, id`
    // tiebreak this test exists to pin lives in the repo query, not here. A
    // copy that drifts from the query it mirrors would leave the regression
    // undetected. One repo call is a single snapshot by construction, so it
    // re-couples the assertion to the real `ORDER BY` without reopening the
    // flake.
    let listed = r.list_users(wide_page()).await.expect("repo listing");
    let repo_order: Vec<Uuid> = listed
        .iter()
        .map(|u| u.id)
        .filter(|id| seeded.contains(id))
        .collect();
    let walk_order: Vec<Uuid> = walked
        .iter()
        .copied()
        .filter(|id| seeded.contains(id))
        .collect();
    assert_eq!(
        repo_order, walk_order,
        "the raw page walk has drifted from PermissionsRepo::list_users — \
         update the SQL above to match `mysql::users::list_users`"
    );

    for sub in &seeded_subs {
        cleanup_user(&p, sub).await;
    }
}

/// Parity with pg pagination coverage for `list_databases`: `limit` bounds the
/// row count, `offset` shifts the window by exactly that many rows.
///
/// Anchors on our seeded block instead of `baseline[0..N]`. `list_databases`
/// orders by `(server, db_name)`, so a concurrent test inserting a database
/// with a lexicographically-earlier `server` shifts absolute positions
/// mid-test. The seeded block itself is contiguous (same `server` + monotone
/// `db_name`) and only we can touch it, so `offset = block_start + k` is a
/// stable reference point once we've located `block_start`. We retry the
/// windowed reads a few times to survive a concurrent insert landing between
/// the `wide` snapshot and the offset read.
#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_list_databases_honours_limit_and_offset() {
    let p = mysql_pool().await;
    let r = MysqlPermissionsRepo::new(p.clone());
    // Same server label for all three so a single `cleanup_server` sweeps them
    // (and any grant that happens to reference them).
    let server = format!("mysql-dbpage-{}", Uuid::new_v4().simple());
    let mut seeded_ids = Vec::with_capacity(3);
    for i in 0..3 {
        let db = r
            .create_database(&server, &format!("db-{i}"), DbType::Postgres)
            .await
            .expect("seed db");
        seeded_ids.push(db.id);
    }

    // limit alone: any page with `limit=2` must return at most two rows,
    // independent of surrounding DB state.
    let narrow = r
        .list_databases(Page::new(Some(2), None))
        .await
        .expect("limited");
    assert!(
        narrow.len() <= 2,
        "limit must bound the row count, got {}",
        narrow.len()
    );
    assert_eq!(
        narrow.len(),
        2,
        "the DB has ≥3 rows we seeded; expect a full page"
    );

    // offset: locate our block, then verify `offset = block_start + 1` skips
    // the first seeded row and returns the next two. Retry across concurrent
    // churn since the block's absolute position is not stable.
    let mut verified = false;
    let mut last_shifted: Vec<Uuid> = Vec::new();
    let mut last_expected: Vec<Uuid> = vec![seeded_ids[1], seeded_ids[2]];
    for _ in 0..5 {
        let wide = r
            .list_databases(Page::new(Some(Page::MAX_LIMIT), None))
            .await
            .expect("wide");
        let Some(block_start) = wide.iter().position(|d| d.server == server) else {
            continue;
        };
        let block_start = block_start as u32;
        // Confirm the block is still where we think it is before checking the
        // shifted window — a shift between these two reads would surface as an
        // anchor mismatch, and we simply retry.
        let anchor = r
            .list_databases(Page::new(Some(3), Some(block_start)))
            .await
            .expect("anchor");
        if anchor.iter().map(|d| d.id).collect::<Vec<_>>() != seeded_ids {
            continue;
        }
        let shifted = r
            .list_databases(Page::new(Some(2), Some(block_start + 1)))
            .await
            .expect("offset");
        last_shifted = shifted.iter().map(|d| d.id).collect();
        last_expected = vec![seeded_ids[1], seeded_ids[2]];
        if last_shifted == last_expected {
            verified = true;
            break;
        }
    }

    cleanup_server(&p, &server).await;
    assert!(
        verified,
        "offset must shift the window by exactly that many rows (last shifted {last_shifted:?}, expected {last_expected:?})",
    );
}

/// Parity with pg pagination coverage for `list_grants`. Seeds three grants
/// for one user, walks them in two-row pages, and asserts every seeded id
/// shows up once — same duplicate-free / total-ordering property as
/// `list_users`, since the filter path uses the same `ORDER BY`.
#[tokio::test]
#[serial_test::parallel(world)]
async fn mysql_list_grants_pagination_covers_every_row_without_duplicates() {
    let p = mysql_pool().await;
    let r = MysqlPermissionsRepo::new(p.clone());
    let sub = unique_sub("mysql-grantpage");
    let user = r
        .upsert_user(&sub, "gp@example.com", &[])
        .await
        .expect("user upsert");
    let server = format!("mysql-grantpage-{}", Uuid::new_v4().simple());

    let mut seeded_grant_ids = Vec::with_capacity(3);
    for i in 0..3 {
        let db = r
            .create_database(&server, &format!("db-{i}"), DbType::Postgres)
            .await
            .expect("db create");
        let grant = r
            .create_grant(
                user.id,
                GrantTarget::Specific { database_id: db.id },
                GrantAction::QueryRead,
                json!({}),
            )
            .await
            .expect("grant create");
        seeded_grant_ids.push(grant.id);
    }

    let mut walked = Vec::new();
    let mut offset = 0u32;
    loop {
        let page = r
            .list_grants(Some(user.id), None, Page::new(Some(2), Some(offset)))
            .await
            .expect("page");
        if page.is_empty() {
            break;
        }
        assert!(page.len() <= 2, "page overran its limit");
        walked.extend(page.iter().map(|g| g.id));
        offset += 2;
    }

    let mut unique = walked.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(
        unique.len(),
        walked.len(),
        "a grant was returned on more than one page"
    );
    for id in &seeded_grant_ids {
        assert!(
            walked.contains(id),
            "seeded grant {id} was skipped by the page walk"
        );
    }

    cleanup_user(&p, &sub).await;
    cleanup_server(&p, &server).await;
}

/// Parity with pg's `raw_insert_with_both_specific_and_wildcard_is_rejected_by_check`.
/// Mysql 8 enforces CHECK constraints, so the XOR is a real safety net behind
/// the typed `GrantTarget` — not just documentation — on this backend too.
#[tokio::test]
#[serial_test::parallel(world)]
async fn raw_insert_with_both_specific_and_wildcard_is_rejected_by_check() {
    let p = mysql_pool().await;
    let r = MysqlPermissionsRepo::new(p.clone());
    let sub = unique_sub("mysql-xorcheck");
    let server = format!("mysql-xor-{}", Uuid::new_v4().simple());

    let user = r
        .upsert_user(&sub, "x@example.com", &[])
        .await
        .expect("user upsert");
    let db = r
        .create_database(&server, "app", DbType::Postgres)
        .await
        .expect("db create");

    // Both `database_id` AND `db_name_wildcard = TRUE` → must violate
    // permissions_grants_target_xor_wildcard_check.
    let err = sqlx::query(
        "INSERT INTO permissions_grants \
         (id, user_id, server, database_id, db_name_wildcard, action, constraints_json) \
         VALUES (?, ?, ?, ?, TRUE, 'query_read', '{}')",
    )
    .bind(Uuid::new_v4().to_string())
    .bind(user.id.to_string())
    .bind(&server)
    .bind(db.id.to_string())
    .execute(&p)
    .await
    .expect_err("CHECK must reject the contradictory row");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("permissions_grants_target_xor_wildcard_check"),
        "expected XOR check violation, got: {msg}"
    );
    cleanup_user(&p, &sub).await;
    cleanup_server(&p, &server).await;
}

/// Migration 0004: subjects differing only in case are two identities. Under
/// the old case-insensitive collation the second upsert overwrote the first.
#[tokio::test]
#[serial_test::parallel(world)]
async fn subjects_differing_only_in_case_stay_distinct() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let lower = unique_sub("mysql-case");
    let upper = lower.to_uppercase();
    let a = r.upsert_user(&lower, "a@example.com", &[]).await.unwrap();
    let b = r.upsert_user(&upper, "b@example.com", &[]).await.unwrap();
    assert_ne!(a.id, b.id, "case-variant subject must not hit the same row");
    let fetched = r.get_user_by_sub(&lower).await.unwrap().unwrap();
    assert_eq!(fetched.user_email, "a@example.com");
    cleanup_user(&pool, &lower).await;
    cleanup_user(&pool, &upper).await;
}

/// Migration 0005: a Mongo target registers.
#[tokio::test]
#[serial_test::parallel(world)]
async fn mongo_db_type_round_trips() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let server = unique_sub("mysql-mongo");
    let db = r
        .create_database(&server, "events", DbType::Mongo)
        .await
        .expect("mongo accepted");
    assert_eq!(
        r.get_database(db.id).await.unwrap().unwrap().db_type,
        DbType::Mongo
    );
    cleanup_server(&pool, &server).await;
}

/// The resolver's one-query join drops a specific grant whose database is
/// soft-deleted and keeps wildcards, exactly like the pg store.
#[tokio::test]
#[serial_test::parallel(world)]
async fn live_grants_for_sub_drops_soft_deleted_databases() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("mysql-live");
    let server = unique_sub("mysql-live-server");
    let user = r.upsert_user(&sub, "l@example.com", &[]).await.unwrap();
    let kept = r
        .create_database(&server, "app", DbType::Postgres)
        .await
        .unwrap();
    let gone = r
        .create_database(&server, "old", DbType::Postgres)
        .await
        .unwrap();
    for target in [
        GrantTarget::Specific {
            database_id: kept.id,
        },
        GrantTarget::Specific {
            database_id: gone.id,
        },
        GrantTarget::Wildcard {
            server: server.clone(),
        },
    ] {
        r.create_grant(user.id, target, GrantAction::QueryRead, json!({}))
            .await
            .unwrap();
    }
    assert!(r.soft_delete_database(gone.id).await.unwrap());

    let live = r.live_grants_for_sub(&sub).await.unwrap();
    let mut names: Vec<Option<String>> = live.iter().map(|g| g.db_name.clone()).collect();
    names.sort();
    assert_eq!(names, vec![None, Some("app".to_string())]);
    assert!(live.iter().all(|g| g.server == server));
    cleanup_user(&pool, &sub).await;
    cleanup_server(&pool, &server).await;
}

/// The gateway never writes this store, so nothing keeps a database row called
/// `*` out of it. A grant on that one row must not read as a grant on every
/// database: the load fails, and the subject's calls are denied.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_on_a_row_named_star_fails_the_load() {
    let repo = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("star-row");
    let server = unique_sub("star-server");
    let user = repo.upsert_user(&sub, "u@example.com", &[]).await.unwrap();
    let row = repo
        .create_database(&server, "*", DbType::Postgres)
        .await
        .expect("the store itself takes the name");
    let grant = repo
        .create_grant(
            user.id,
            GrantTarget::Specific {
                database_id: row.id,
            },
            GrantAction::QueryRead,
            json!({ "row_limit": 10 }),
        )
        .await
        .unwrap();

    let loaded = load_db_grants_for(&repo, &sub).await;
    cleanup_user(&pool, &sub).await;
    cleanup_server(&pool, &server).await;
    assert!(
        matches!(loaded, Err(LoadError::ReservedName { grant_id }) if grant_id == grant.id),
        "{loaded:?}"
    );
}

/// The column's collation ignores a zero-width space, so `=` alone would hand
/// one subject's grants to another whose `sub` only looks the same.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_look_alike_sub_reads_no_grants() {
    let r = repo().await;
    let pool = mysql_pool().await;
    let sub = unique_sub("look-alike");
    let user = r.upsert_user(&sub, "l@example.com", &[]).await.unwrap();
    let target = GrantTarget::Wildcard {
        server: "look-alike".into(),
    };
    r.create_grant(user.id, target, GrantAction::QueryRead, json!({}))
        .await
        .unwrap();

    let own = r.live_grants_for_sub(&sub).await.unwrap().len();
    let other = format!("{sub}\u{200b}");
    let theirs = r.live_grants_for_sub(&other).await.unwrap().len();
    cleanup_user(&pool, &sub).await;
    assert_eq!((own, theirs), (1, 0));
}
