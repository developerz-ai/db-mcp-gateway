//! What an answer to a refused statement may hold of it: names, operators and
//! `$n`. A comment, a string or a number of the caller's can be anything, and
//! the message goes into the audit row: a word planted in each is in no answer,
//! wherever in the statement the server points.

use proptest::prelude::*;

use super::super::super::rejection::{DbRejection, Given};
use super::super::redact::rejection_message;
use super::lookup::{Column, Entry};
use super::statement::Statement;
use super::suggest::advise;
use super::trouble::Trouble;

/// Their tokens stand between blanks, and hold none.
const STATEMENTS: &[&str] = &[
    "SELECT t . nope FROM app . t AS t WHERE o . id = ANY ( $1 ) AND t . a <= 'canary'",
    "SELECT round ( t . total , 'canary' , $1 , x ) FROM app . t t WHERE NOT b",
    "SELECT CAST ( t . a AS int ) , t . a :: app . kind [ ] , E'canary' FROM t",
    "SELECT 1 FROM t WHERE t . a NOT IN ( $1 , 4242 ) OR t . b IN ( $2 ) OR a IN ( 4242 )",
    "SELECT ( t . c ) . d || $canary$x$canary$ = \"T\" . \"b.\"\"c\"\"\" FROM ONLY t , \"T\"",
    "WITH x AS ( SELECT a FROM t ) UPDATE app . t SET a = $1 FROM x WHERE t . a LIKE x . a",
];

/// What can stand there instead: comments, one of nothing but the characters of
/// an operator, right behind the token and right before the next.
const BETWEEN: &[&str] = &[
    " ",
    "\n",
    "/*canary*/",
    " /* canary */ ",
    "/*@@@*/",
    "--canary\n",
    " -- canary\n ",
];

/// The refusals an answer is made for, with the types the server names.
fn refusals() -> Vec<(&'static str, &'static str, Option<Given>)> {
    let name = |name: &str| name.to_owned();
    let operator = |left: &str, right: &str| Given::Operator {
        left: Some(name(left)),
        symbol: name("="),
        right: name(right),
    };
    let unlike = Given::Unlike(name("text"), name("integer"));
    let assigned = Given::Assigned {
        column: name("integer"),
        value: name("text"),
    };
    let cast = Given::Cast {
        from: name("jsonb"),
        to: name("uuid[]"),
    };
    let arguments = ["double precision", "unknown", "text", "integer"];
    vec![
        ("42703", "errorMissingColumn", None),
        ("42702", "scanNSItemForColumn", None),
        ("42P01", "errorMissingRTE", None),
        ("42P01", "parserOpenTable", None),
        ("42601", "scanner_yyerror", None),
        ("22P02", "enum_in", None),
        ("42883", "op_error", None),
        ("42883", "op_error", Some(operator("uuid", "text"))),
        ("42883", "op_error", Some(operator("text", "jsonb"))),
        ("42883", "op_error", Some(operator("text", "bigint"))),
        (
            "42883",
            "ParseFuncOrColumn",
            Some(Given::Arguments(arguments.map(name).to_vec())),
        ),
        ("42804", "select_common_type", Some(unlike)),
        (
            "42804",
            "coerce_to_boolean",
            Some(Given::Condition(name("integer"))),
        ),
        ("42804", "transformAssignedExpr", Some(assigned)),
        ("42846", "transformTypeCast", Some(cast)),
    ]
}

fn catalog() -> Vec<Entry> {
    let column = |name: &str| {
        Entry::Column(Column {
            source: 0,
            spelled: name.to_owned(),
            name: name.to_owned(),
            data_type: "text".to_owned(),
            labels: None,
        })
    };
    let signature = |spelled: &str| Entry::Signature(spelled.to_owned());
    vec![
        column("a"),
        column("total"),
        column("nop"),
        signature("round(numeric,text,text,integer)"),
        Entry::AllSeen,
    ]
}

/// All that is told of a refusal at the character `position` of `sql`.
fn told(sql: &str, position: usize) -> Vec<String> {
    let mut told = Vec::new();
    for (sqlstate, raised_by, given) in refusals() {
        let message = rejection_message(sqlstate, Some(raised_by), Some(position), sql);
        let rejection = DbRejection::new(sqlstate, &message, "app")
            .with_position(Some(position))
            .with_raised_by(Some(raised_by))
            .with_given(given);
        let statement = Statement::read(sql, position);
        if let Some(trouble) = Trouble::of(&rejection, &statement, sql) {
            let advice = advise(&trouble, &statement, &catalog());
            told.extend(advice.near_misses);
            told.extend(advice.hints);
        }
        told.push(message);
    }
    told
}

#[test]
fn an_answer_is_made_of_the_names() {
    let sql = STATEMENTS[0];
    let at = |token: &str| sql.find(token).expect("a token") + 1;
    let told_at = |token: &str| told(sql, at(token)).join("; ");
    assert!(told_at("t . nope").contains("column does not exist: t.nope"));
    assert!(told_at("= ANY").contains("cast one side: $1::uuid[], or o.id::text"));
}

proptest! {
    #[test]
    fn what_stands_between_names_is_in_no_answer(
        statement in prop::sample::select(STATEMENTS),
        between in prop::collection::vec(prop::sample::select(BETWEEN), 40),
        at in any::<prop::sample::Index>(),
    ) {
        let tokens: Vec<&str> = statement.split(' ').collect();
        let at = at.index(tokens.len());
        let mut sql = String::new();
        let mut position = 0;
        for (nth, (token, between)) in tokens.iter().zip(between.iter().cycle()).enumerate() {
            if nth == at {
                position = sql.chars().count() + 1;
            }
            sql.push_str(token);
            sql.push_str(between);
        }
        for told in told(&sql, position) {
            for planted in ["canary", "@@@", "4242", "/*", "--"] {
                prop_assert!(!told.contains(planted), "{}: {}", sql, told);
            }
        }
    }
}
