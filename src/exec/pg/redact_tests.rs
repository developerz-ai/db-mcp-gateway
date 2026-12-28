use super::*;

#[test]
fn the_name_at_the_error_position_is_kept_as_the_caller_spelled_it() {
    for (sqlstate, position, sql, want) in [
        (
            "42P01",
            15,
            "SELECT * FROM Usres",
            "relation does not exist: Usres",
        ),
        (
            "42P01",
            15,
            r#"SELECT * FROM "My ""T""".x WHERE true"#,
            r#"relation does not exist: "My ""T""".x"#,
        ),
        (
            "42P01",
            15,
            "SELECT * FROM nope.t, u",
            "relation does not exist: nope.t",
        ),
        ("42601", 10, "SELECT 1 FORM t", "syntax error: FORM"),
        (
            "42883",
            8,
            "SELECT nope(1)",
            "function or operator does not exist: nope",
        ),
        (
            "42703",
            8,
            "SELECT t.nöpe::int FROM t",
            "column does not exist: t.nöpe",
        ),
        (
            "42703",
            8,
            "SELECT o . sal🙂ary FROM t",
            "column does not exist: o.sal🙂ary",
        ),
        (
            "42P01",
            15,
            "SELECT * FROM app/* why */.-- when\n\"T\"",
            "relation does not exist: app.\"T\"",
        ),
        // What it is to the server is not certain.
        (
            "42703",
            8,
            r#"SELECT o.U&"n\0061me" FROM t"#,
            "column does not exist",
        ),
    ] {
        assert_eq!(rejection_message(sqlstate, None, Some(position), sql), want);
    }
}

#[test]
fn an_error_raised_over_row_data_names_nothing() {
    // The alias spells the very word a row could hold.
    let sql = "SELECT email::regclass AS alice FROM users";
    for sqlstate in [
        "3F000", "22P02", "22021", "23505", "P0001", "XX000", "55000",
    ] {
        for position in [None, Some(8), Some(26)] {
            let message = rejection_message(sqlstate, None, position, sql);
            assert_eq!(
                message,
                wording(sqlstate, None),
                "{sqlstate} at {position:?}"
            );
        }
    }
    // A parser-class code without a position was raised at run time.
    for sqlstate in ["42P01", "42704", "42883", "42601", "42501"] {
        assert_eq!(
            rejection_message(sqlstate, None, None, sql),
            wording(sqlstate, None)
        );
    }
}

#[test]
fn a_position_on_a_cast_names_nothing() {
    for (sql, position) in [
        ("SELECT email::regclass FROM users", 8),
        ("SELECT email :: regclass FROM users", 8),
        ("SELECT email::regclass FROM users", 13),
        ("SELECT CAST(email AS regclass) FROM users", 8),
        ("SELECT 'users'::regclass", 8),
    ] {
        let message = rejection_message("42P01", None, Some(position), sql);
        assert_eq!(message, "relation does not exist", "{sql} at {position}");
    }
}

/// However the two are kept apart, and whatever the name is written in.
#[test]
fn a_cast_is_seen_behind_any_name() {
    for sql in [
        "SELECT email🙂::regclass FROM users",
        "SELECT email\u{3000}::regclass FROM users",
        "SELECT email /* the :: */ ::regclass FROM users",
        "SELECT email -- of\n::regclass FROM users",
        "SELECT o . email::regclass FROM users o",
        r#"SELECT U&"em\0061il"::regclass FROM users"#,
        "SELECT o.Émail::regclass FROM users o",
    ] {
        let message = rejection_message("42P01", None, Some(8), sql);
        assert_eq!(message, "relation does not exist", "{sql}");
        assert_eq!(safe_hint("42P01", Some(8), sql, Some("a hint")), None);
    }
}

#[test]
fn a_position_on_no_identifier_names_nothing() {
    for (sql, position) in [
        ("SELECT 1", 99),
        ("SELECT 1", 0),
        ("SELECT 1 2", 10),
        ("SELECT 1 + 'a'", 10),
        (r#"SELECT "unterminated"#, 8),
    ] {
        let message = rejection_message("42601", None, Some(position), sql);
        assert_eq!(message, "syntax error", "{sql} at {position}");
    }
    let long = format!("SELECT * FROM {}", "t".repeat(MAX_NAME_CHARS + 1));
    assert_eq!(
        rejection_message("42P01", None, Some(15), &long),
        "relation does not exist"
    );
}

#[test]
fn a_hint_passes_only_for_a_located_parser_diagnostic_off_a_cast() {
    let hint = Some("No function matches the given name and argument types.");
    let sql = "SELECT emial FROM users";
    assert_eq!(safe_hint("42883", Some(8), sql, hint), hint);
    // A column hint can name a column outside the role's column grants.
    let column = Some("Perhaps you meant to reference the column \"users.email\".");
    assert_eq!(safe_hint("42703", Some(8), sql, column), None);
    assert_eq!(safe_hint("42702", Some(8), sql, column), None);
    // A syntax error located on no identifier still keeps its hint.
    assert_eq!(safe_hint("42601", Some(10), "SELECT 1 2", hint), hint);
    // Raised at run time (no position), or outside class 42: dropped.
    assert_eq!(safe_hint("42883", None, sql, hint), None);
    assert_eq!(safe_hint("22P02", Some(8), sql, hint), None);
    assert_eq!(safe_hint("P0001", Some(8), sql, hint), None);
    // On a cast operand the lookup ran over row data.
    let cast = "SELECT email::regclass FROM users";
    assert_eq!(safe_hint("42P01", Some(8), cast, hint), None);
    assert_eq!(safe_hint("42601", Some(10), "SELECT 1 2", None), None);
}

/// One SQLSTATE, unlike mistakes: `SELECT o.id FROM orders` has its table, and
/// `WHERE count(*) > 1` lacks no GROUP BY.
#[test]
fn the_raising_function_tells_mistakes_of_one_sqlstate_apart() {
    for (sqlstate, raised_by, sql, marker, want) in [
        (
            "42P01",
            "errorMissingRTE",
            "SELECT o.id FROM orders",
            "o.id",
            "missing FROM-clause entry for the table of: o.id",
        ),
        (
            "42P01",
            "parserOpenTable",
            "SELECT 1 FROM ordres",
            "ordres",
            "relation does not exist: ordres",
        ),
        (
            "42803",
            "check_ungrouped_columns_walker",
            "SELECT a, count(*) FROM t",
            "a,",
            "column must appear in GROUP BY or an aggregate: a",
        ),
        (
            "42803",
            "check_agglevels_and_constraints",
            "SELECT 1 FROM t WHERE count(*) > 1",
            "count",
            "an aggregate cannot stand here (in WHERE, ON or GROUP BY, or inside another); \
             HAVING filters groups: count",
        ),
        (
            "42883",
            "op_error",
            "SELECT 1 FROM t WHERE a <= $1",
            "<=",
            "operator does not exist for these types: <=",
        ),
        (
            "42883",
            "op_error",
            "SELECT 1 FROM t WHERE a IN ($1)",
            "IN",
            "operator does not exist for these types: IN",
        ),
        // A comment is none of it, whatever it is written with.
        (
            "42883",
            "op_error",
            "SELECT 1 FROM t WHERE a <=/*@@@*/ $1",
            "<=",
            "operator does not exist for these types: <=",
        ),
        // Class 22 is raised over values: the literal is never repeated.
        (
            "22P02",
            "enum_in",
            "SELECT 1 FROM t WHERE a = 'x'",
            "'x'",
            "not a value of the enum type",
        ),
    ] {
        let position = sql.find(marker).map(|at| at + 1);
        let message = rejection_message(sqlstate, Some(raised_by), position, sql);
        assert_eq!(message, want, "{sql}");
    }
}
