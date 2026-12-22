use super::*;

fn arguments(call: &Value) -> Arguments {
    let mut call = call.clone();
    call["server"] = "s".into();
    call["database"] = "d".into();
    serde_json::from_value(call).expect("valid arguments")
}

/// The call `hint` asks for after `call`; `None` when it leaves the arguments
/// to the caller.
fn follow(call: &Value, hint: &str) -> Option<Value> {
    let (start, end) = (hint.find(": call again with {")?, hint.rfind('}')?);
    let start = start + ": call again with ".len();
    let next: Value = serde_json::from_str(&hint[start..=end]).expect("arguments are JSON");
    if hint[end..].starts_with("} instead") {
        return Some(next);
    }
    assert!(hint[end..].starts_with("} added"), "{hint}");
    let mut merged = call.clone();
    for (key, value) in next.as_object().expect("object") {
        merged[key] = value.clone();
    }
    Some(merged)
}

/// Every way to narrow a call, at every detail.
fn every_call() -> Vec<Value> {
    let mut calls = Vec::new();
    for detail in [None, Some("names"), Some("columns"), Some("full")] {
        for set in 0..8 {
            let mut call = json!({});
            for (bit, (key, value)) in [
                ("schema", "sales"),
                ("table", "crm.orders"),
                ("search", "order"),
            ]
            .into_iter()
            .enumerate()
            {
                if set & (1 << bit) != 0 {
                    call[key] = value.into();
                }
            }
            if let Some(detail) = detail {
                call["detail"] = detail.into();
            }
            calls.push(call);
        }
    }
    calls
}

/// What a call asks for, defaults spelled out: two calls that differ only in
/// a spelled-out default are the same call.
fn meaning(call: &Value) -> Value {
    let args = arguments(call);
    let schema = args
        .schema
        .or_else(|| args.search.is_none().then(|| DEFAULT_SCHEMA.to_owned()));
    json!([
        schema,
        args.table,
        args.search,
        format!("{:?}", args.detail)
    ])
}

/// A database where nothing ever matches: an agent that does what each hint
/// says never sends the same call twice, and comes to an end.
#[test]
fn no_hint_leads_back_to_a_call_already_made() {
    let schemas = ["public".to_owned(), "sales".to_owned()];
    type Hint<'a> = &'a dyn Fn(&Arguments) -> String;
    let on_postgres: Hint<'_> = &|args| postgres(args, &schemas);
    let without_schemas: Hint<'_> = &|args| postgres(args, &[]);
    for hint_for in [on_postgres, without_schemas, &mongo] {
        for start in every_call() {
            let mut made = Vec::new();
            let mut call = start.clone();
            loop {
                assert!(
                    !made.contains(&meaning(&call)),
                    "{start}: {call} again after {made:?}"
                );
                made.push(meaning(&call));
                let hint = hint_for(&arguments(&call));
                match follow(&call, &hint) {
                    Some(next) => call = next,
                    None => break,
                }
            }
        }
    }
}

/// The default detail cannot find one, so its miss has to say so.
#[test]
fn a_miss_at_the_default_detail_leads_to_materialized_views() {
    for call in [
        json!({ "table": "daily" }),
        json!({ "search": "daily" }),
        json!({ "schema": "public", "search": "daily" }),
    ] {
        let hint = postgres(&arguments(&call), &["public".to_owned()]);
        assert!(hint.contains("materialized views"), "{call}: {hint}");
        let next = follow(&call, &hint).expect("a call");
        assert_eq!(
            next,
            json!({ "search": "daily", "detail": "names" }),
            "{call}"
        );
    }
}

#[test]
fn a_searched_term_is_named_not_suggested_again() {
    let call = json!({ "search": "order", "detail": "names" });
    let hint = postgres(&arguments(&call), &["public".to_owned()]);
    assert!(hint.contains(r#"in any schema contains "order""#), "{hint}");
    assert!(hint.contains("`schemas`"), "{hint}");
}

#[test]
fn a_qualified_table_is_taken_apart() {
    let call = json!({ "table": "sales.orders", "detail": "full" });
    let hint = postgres(&arguments(&call), &[]);
    assert_eq!(
        follow(&call, &hint),
        Some(json!({ "schema": "sales", "table": "orders", "detail": "full" }))
    );
}

/// With nowhere left to look, no call is suggested.
#[test]
fn an_empty_database_says_so() {
    let call = json!({ "detail": "names" });
    let hint = postgres(&arguments(&call), &["public".to_owned()]);
    assert!(hint.contains("sees no table in this database"), "{hint}");
    let hint = mongo(&arguments(&call));
    assert!(hint.contains("sees no collection"), "{hint}");
}
