//! One statement, counted in the text: nothing after a `;` is run or read,
//! whatever the parser makes of it.

use super::*;

fn several(sql: &str, count: usize, line: u64, column: u64) {
    let second = Placed::new(count, Some(SqlLocation { line, column }));
    assert_eq!(refused(sql), GuardError::MultiStatement(second), "`{sql}`");
}

#[test]
fn every_statement_is_counted_and_the_second_is_placed() {
    several("SELECT 1; SELECT 2", 2, 1, 11);
    several(";SELECT 1;;(SELECT 2);", 2, 1, 12);
    several("BEGIN;\nSELECT 'é;';\n\nCOMMIT;", 3, 2, 1);
    several("SELECT (1);(SELECT 2)", 2, 1, 12);
    // Neither part parses: the count comes first.
    several("SELECT 1 END; \\d t", 2, 1, 15);
    several("SET a TO; SELECT", 2, 1, 11);
    // A `;` inside parentheses is no part of a statement either.
    several("SELECT (1; SELECT 2)", 2, 1, 12);
}

#[test]
fn a_semicolon_that_ends_or_is_data_is_not_a_second_statement() {
    for sql in [
        "SELECT 1;",
        ";;SELECT 1;;",
        "(SELECT 1);",
        "SELECT ';SELECT 2', $$;SELECT 3$$, \";\" FROM t",
        "SELECT 1 -- ;SELECT 2",
        "SELECT 1; /* ;SELECT 2 */ ;",
    ] {
        ok(sql);
    }
}
