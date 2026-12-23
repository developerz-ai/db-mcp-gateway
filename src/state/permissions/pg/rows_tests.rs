//! Against the allocator, not against another calculation.

use chrono::Utc;
use serde_json::json;
use uuid::Uuid;

use super::super::databases::database_bytes;
use super::super::grants::grant_bytes;
use super::super::users::user_bytes;
use super::*;
use crate::exec::counting_allocator::measure;
use crate::transport::admin::databases::DatabaseResponse;
use crate::transport::admin::grants::GrantResponse;
use crate::transport::admin::users::UserResponse;

/// A page of `row`s, and what its answer is written from.
fn is_charged<T, A: From<T>>(row: impl Fn() -> T, bytes: impl Fn(&T) -> usize) {
    let mut charged = 0;
    let (_answer, _, most) = measure(|| {
        // One past a power of two: the list has just doubled.
        let mut list = Vec::new();
        (0..257).for_each(|_| list.push(row()));
        charged = list.iter().map(bytes).sum();
        list.into_iter().map(A::from).collect::<Vec<A>>()
    });
    let kind = std::any::type_name::<T>();
    assert!(most <= charged, "{kind}: {most} held, {charged} charged");
}

#[test]
fn a_page_is_charged_what_it_takes() {
    let (id, now) = (Uuid::nil(), Utc::now());
    for (groups, name) in [(0, "a"), (256, "a"), (256, "a".repeat(255).as_str())] {
        let user = || PermissionsUser {
            id,
            user_sub: name.into(),
            user_email: name.into(),
            groups: (0..groups).map(|_| name.to_owned()).collect(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        is_charged::<_, UserResponse>(user, user_bytes);
        let database = || PermissionsDatabase {
            id,
            server: name.into(),
            db_name: name.into(),
            db_type: DbType::Postgres,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        is_charged::<_, DatabaseResponse>(database, database_bytes);
        let grant = || PermissionsGrant {
            id,
            user_id: id,
            target: GrantTarget::Wildcard {
                server: name.into(),
            },
            action: GrantAction::QueryRead,
            constraints: json!({ "require_reason": true, "row_limit": 10, "note": name }),
            created_at: now,
            updated_at: now,
            revoked_at: None,
            expires_at: None,
        };
        is_charged::<_, GrantResponse>(grant, grant_bytes);
    }
}
