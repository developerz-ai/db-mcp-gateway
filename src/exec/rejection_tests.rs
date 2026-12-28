use super::*;

#[test]
fn kind_follows_sqlstate() {
    let kind = |code| DbRejection::new(code, "m", "app").kind();
    assert_eq!(kind("42501"), RejectionKind::PermissionDenied);
    assert_eq!(kind("25006"), RejectionKind::PermissionDenied);
    assert_eq!(kind("42P01"), RejectionKind::UndefinedObject);
    assert_eq!(kind("42703"), RejectionKind::UndefinedObject);
    assert_eq!(kind("42601"), RejectionKind::Other);
    assert_eq!(kind("NOPERM"), RejectionKind::PermissionDenied);
    assert_eq!(kind("WRONGTYPE"), RejectionKind::Other);
}

#[test]
fn redacts_the_quoted_role_name_only() {
    let r = DbRejection::new(
        "42501",
        r#"permission denied to set role "app" for application"#,
        "app",
    );
    assert_eq!(
        r.message(),
        r#"permission denied to set role "<role>" for application"#
    );
    assert_eq!(r.to_string(), format!("42501 {}", r.message()));
}

#[test]
fn redacts_quoted_role_occurrences_that_share_a_quote() {
    let r = DbRejection::new("42501", r#"role "app"app" and "app""app""#, "app");
    assert!(!r.message().contains(r#""app""#), "{}", r.message());
    assert_eq!(r.message(), r#"role "<role>"<role>" and "<role>""<role>""#);
}

#[test]
fn hint_is_role_redacted_and_position_shifts_behind_a_prefix() {
    let r = DbRejection::new("42501", "m", "app")
        .with_position(Some(30))
        .with_hint(Some(r#"grant it to "app""#), "app")
        .behind_prefix(22);
    assert_eq!(r.hint(), Some(r#"grant it to "<role>""#));
    assert_eq!(r.position(), Some(8));
    assert_eq!(r.behind_prefix(9).position(), None);
}

#[test]
fn advice_follows_the_servers_hint_with_the_role_redacted() {
    let told = |advice: &[&str]| {
        let advice: Vec<String> = advice.iter().map(|text| (*text).to_owned()).collect();
        let r = DbRejection::new("42883", "m", "app").with_hint(Some("Cast it."), "app");
        r.with_advice(&advice, "app").hint().map(str::to_owned)
    };
    assert_eq!(told(&[]).as_deref(), Some("Cast it."));
    assert_eq!(
        told(&[r#"a "app""#, "x is uuid"]).as_deref(),
        Some(r#"Cast it. a "<role>"; x is uuid"#)
    );
    // Too long, it is left out and not cut, which could be in a name.
    let long = "customer_id, ".repeat(MAX_ADVICE / 10);
    assert_eq!(told(&["a", &long, "b"]).as_deref(), Some("Cast it. a; b"));
}

#[test]
fn caps_message_length() {
    let long = "x".repeat(MAX_MESSAGE_CHARS * 2);
    let r = DbRejection::new("22P02", &long, "app");
    assert_eq!(r.message().chars().count(), MAX_MESSAGE_CHARS);
}
