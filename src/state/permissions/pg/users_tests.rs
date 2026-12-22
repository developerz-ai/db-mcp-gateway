//! Against the allocator, not against another calculation.

use chrono::Utc;

use super::*;
use crate::exec::counting_allocator::measure;

fn user(groups: usize, name: &str) -> PermissionsUser {
    PermissionsUser {
        id: Uuid::nil(),
        user_sub: name.into(),
        user_email: name.into(),
        groups: (0..groups).map(|_| name.to_owned()).collect(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
        deleted_at: None,
    }
}

#[test]
fn a_page_of_users_is_charged_what_it_takes() {
    for (groups, name) in [(0, "a"), (256, "a"), (256, "a".repeat(255).as_str())] {
        // One past a power of two: the list has just doubled.
        let list = || {
            let mut list = Vec::new();
            (0..257).for_each(|_| list.push(user(groups, name)));
            list
        };
        let (users, held, _) = measure(list);
        let charged: usize = users.iter().map(user_bytes).sum();
        assert!(held <= charged, "{groups}: {held} held, {charged} charged");
    }
}
