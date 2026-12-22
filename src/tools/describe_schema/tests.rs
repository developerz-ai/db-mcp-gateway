use super::*;

/// Confirms `assemble_tables` correctly groups consecutive rows by
/// (schema, table_name) and decodes is_nullable from the YES/NO text
/// that information_schema returns.
#[test]
fn assemble_groups_by_table_and_decodes_nullable() {
    let rows = vec![
        vec![
            Value::from("public"),
            Value::from("users"),
            Value::from("id"),
            Value::from("bigint"),
            Value::from("NO"),
        ],
        vec![
            Value::from("public"),
            Value::from("users"),
            Value::from("email"),
            Value::from("text"),
            Value::from("YES"),
        ],
        vec![
            Value::from("public"),
            Value::from("orders"),
            Value::from("id"),
            Value::from("bigint"),
            Value::from("NO"),
        ],
    ];
    let exec_result = ExecResult {
        column_types: Vec::new(),
        columns: vec![
            "table_schema".into(),
            "table_name".into(),
            "column_name".into(),
            "data_type".into(),
            "is_nullable".into(),
        ],
        rows,
        truncated: false,
        elapsed_ms: 0,
        rows_affected: None,
    };
    let tables = assemble_tables(&exec_result).unwrap();
    assert_eq!(tables.len(), 2);
    assert_eq!(tables[0].name, "users");
    assert_eq!(tables[0].columns.len(), 2);
    assert!(!tables[0].columns[0].nullable);
    assert!(tables[0].columns[1].nullable);
    assert_eq!(tables[1].name, "orders");
    assert_eq!(tables[1].columns.len(), 1);

    // The default shape is exactly what the tool always answered.
    let listing = render(Detail::Columns, &exec_result, None, None, None).unwrap();
    assert_eq!((listing.count, listing.truncated), (2, false));
    let rendered: Value = serde_json::from_str(&listing.text).unwrap();
    assert_eq!(
        rendered["tables"][0],
        serde_json::json!({ "schema": "public", "name": "users", "columns": [
            { "name": "id", "data_type": "bigint", "nullable": false },
            { "name": "email", "data_type": "text", "nullable": true },
        ]})
    );
    assert_eq!(rendered["truncated"], false);
    for absent in ["schemas", "omitted", "hint"] {
        assert!(rendered.get(absent).is_none(), "{absent}: {rendered}");
    }

    // Capped scan: the table the cut fell in may be partial, so it goes.
    let capped = ExecResult {
        truncated: true,
        ..exec_result
    };
    let tables = assemble_tables(&capped).unwrap();
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].name, "users");
}

#[test]
fn names_and_full_rows_render_one_table_each() {
    let result = |rows: Vec<Vec<Value>>| ExecResult {
        columns: Vec::new(),
        column_types: Vec::new(),
        rows,
        truncated: false,
        elapsed_ms: 0,
        rows_affected: None,
    };
    let names = result(vec![vec!["public".into(), "users".into(), "table".into()]]);
    let listing = render(
        Detail::Names,
        &names,
        Some(vec!["public".into()]),
        None,
        None,
    )
    .unwrap();
    assert_eq!(listing.count, 1);
    let rendered: Value = serde_json::from_str(&listing.text).unwrap();
    assert_eq!(rendered["tables"][0]["kind"], "table");
    assert_eq!(rendered["schemas"], serde_json::json!(["public"]));

    // What the size asks for does not hide that the schemas are missing.
    let cap = Some(MaxBytes::try_from(2).unwrap());
    let unread = Some("no schemas".to_owned());
    let cut = render(Detail::Names, &names, None, cap, unread).unwrap();
    let rendered: Value = serde_json::from_str(&cut.text).unwrap();
    let hint = rendered["hint"].as_str().unwrap();
    assert!(
        hint.contains("`omitted`") && hint.ends_with("; no schemas"),
        "{hint}"
    );

    let full = result(vec![vec![
        "public".into(),
        "users".into(),
        "table".into(),
        Value::Null,
        Value::from(42),
        serde_json::json!([{ "name": "id", "data_type": "bigint", "nullable": false }]),
        serde_json::json!(["id"]),
        serde_json::json!([]),
        serde_json::json!([]),
    ]]);
    let listing = render(Detail::Full, &full, None, None, None).unwrap();
    let rendered: Value = serde_json::from_str(&listing.text).unwrap();
    assert_eq!(rendered["tables"][0]["row_estimate"], 42);
    assert_eq!(
        rendered["tables"][0]["primary_key"],
        serde_json::json!(["id"])
    );
    assert!(rendered["tables"][0].get("comment").is_none());

    assert!(render(Detail::Full, &names, None, None, None).is_err());
    assert!(render(Detail::Names, &full, None, None, None).is_err());
}
