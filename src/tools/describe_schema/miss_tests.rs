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
        // Not among them, and a grant may require it.
        assert!(hint.contains("`reason` stay"), "{hint}");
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
        for set in 0..32 {
            let mut call = json!({});
            for (bit, (key, value)) in [
                ("schema", "sales"),
                ("search", "order"),
                ("table", "crm.orders"),
                ("table", "\"orders\""),
                ("table", "app.\"crm\".\"orders\""),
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
    let on_postgres: Hint<'_> = &|args| postgres(args, Some(&schemas));
    let without_schemas: Hint<'_> = &|args| postgres(args, Some(&[]));
    let schemas_unread: Hint<'_> = &|args| postgres(args, None);
    for hint_for in [on_postgres, without_schemas, schemas_unread, &mongo] {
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
        let hint = postgres(&arguments(&call), Some(&["public".to_owned()]));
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
    let hint = postgres(&arguments(&call), Some(&["public".to_owned()]));
    assert!(hint.contains(r#"in any schema contains "order""#), "{hint}");
    assert!(hint.contains("`schemas`"), "{hint}");
}

#[test]
fn a_table_written_as_in_sql_is_taken_apart() {
    for (table, schema, bare) in [
        ("sales.orders", Some("sales"), "orders"),
        (r#""sales"."orders""#, Some("sales"), "orders"),
        (r#"sales."Order.Items""#, Some("sales"), "Order.Items"),
        (r#""my.sales".orders"#, Some("my.sales"), "orders"),
        (r#""an ""old"" order""#, None, r#"an "old" order"#),
        ("app.sales.orders", Some("sales"), "orders"),
    ] {
        let call = json!({ "table": table, "detail": "full" });
        let next = follow(&call, &postgres(&arguments(&call), Some(&[]))).expect(table);
        assert_eq!(next["table"], bare, "{table}");
        assert_eq!(next["schema"].as_str(), schema, "{table}");
    }
}

/// Neither is SQL's spelling of a name, so it is the name looked for.
#[test]
fn any_other_table_is_searched_for_as_it_stands() {
    for table in ["orders", ".orders", "sales.", "\"orders", "\"a\"b", "a\"b"] {
        let call = json!({ "table": table });
        let next = follow(&call, &postgres(&arguments(&call), Some(&[]))).expect(table);
        assert_eq!(next["search"], table);
    }
}

/// With nowhere left to look, no call is suggested.
#[test]
fn an_empty_database_says_so() {
    let call = json!({ "detail": "names" });
    let hint = postgres(&arguments(&call), Some(&["public".to_owned()]));
    assert!(hint.contains("sees no table in this database"), "{hint}");
    let hint = mongo(&arguments(&call));
    assert!(hint.contains("sees no collection"), "{hint}");
    // Of two empty schemas each would lead to the other for ever.
    let both = ["public".to_owned(), "sales".to_owned()];
    let hint = postgres(&arguments(&call), Some(&both));
    assert!(hint.contains("not tried yet; with none left"), "{hint}");
}

/// Not known is not none: the answer has no `schemas` to point at, and does
/// not say that there is nothing.
#[test]
fn schemas_that_could_not_be_read_are_not_called_empty() {
    for call in [
        json!({ "detail": "names" }),
        json!({ "schema": "sales", "detail": "full" }),
        json!({ "search": "order", "detail": "names" }),
    ] {
        let hint = postgres(&arguments(&call), None);
        assert!(!hint.contains("in this database"), "{call}: {hint}");
        assert!(!hint.contains("`schemas`"), "{call}: {hint}");
        assert!(hint.contains("`search`"), "{call}: {hint}");
    }
}
