use uuid::Uuid;

use super::*;
use crate::exec::answer_memory::{DEFAULT_ANSWER_MEMORY_BYTES, SENT_AHEAD_BYTES};
use crate::exec::counting_allocator::measure;
use crate::state::permissions::GrantAction;
use crate::state::permissions::pg::export::owned_grant_bytes;

/// As the store answers it, with every constraint and an expiry.
fn owned_grant(db_name: Option<&str>) -> (String, LiveGrant) {
    let constraints =
        r#"{"row_limit": 100000, "require_reason": true, "statement_timeout_ms": 30000}"#;
    let grant = LiveGrant {
        id: Uuid::new_v4(),
        server: "production".into(),
        db_name: db_name.map(str::to_owned),
        action: GrantAction::QueryRead,
        constraints: serde_json::from_str(constraints).expect("json"),
        expires_at: Some(Utc::now() + chrono::Duration::days(1)),
    };
    (Uuid::new_v4().to_string(), grant)
}

/// Against the allocator, not against another calculation. `*` as a name makes
/// a grant one that evaluation cannot use.
#[test]
fn a_document_is_charged_what_its_grants_take() {
    let config = Arc::new(ConfigFile::from_yaml_str("servers: []").expect("config"));
    for db_name in [None, Some("app"), Some("*")] {
        let mut charged = 0;
        let read = || {
            // One past a power of two: the list has just doubled.
            let mut rows = Vec::new();
            (0..1025).for_each(|_| rows.push(owned_grant(db_name)));
            charged = rows.iter().map(owned_grant_bytes).sum();
            Effective::new(config.clone(), rows)
        };
        let (effective, _, most) = measure(read);
        assert!(
            most <= charged,
            "{db_name:?}: {most} held, {charged} charged"
        );

        // What spec 03 says an export may have at the default, its text, which
        // grows by eighths, included.
        let now = Utc::now();
        let text = serde_json::to_vec(&Export { effective, now }).expect("json");
        let grant = (charged + text.len() * 9 / 8) / 1025;
        let half = DEFAULT_ANSWER_MEMORY_BYTES / 2 - SENT_AHEAD_BYTES;
        assert!(24_000 * grant < half, "{db_name:?}: {grant}");
    }
}
