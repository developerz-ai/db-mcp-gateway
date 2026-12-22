use std::time::Instant;

use super::super::lookup::MAX_COLUMNS;
use super::super::statement::tests::{SOON, refused_at_mark};
use super::*;

/// `name` as SQL would name it; none here is a reserved word.
fn spell(name: &str) -> String {
    let bare = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
    if name.chars().all(bare) {
        name.to_owned()
    } else {
        format!("\"{name}\"")
    }
}

fn typed(name: &str) -> Name {
    Name {
        text: name.to_owned(),
        quoted: false,
    }
}

fn column(source: usize, name: &str, data_type: &str) -> Entry {
    Entry::Column(Column {
        source,
        spelled: spell(name),
        name: name.to_owned(),
        data_type: data_type.to_owned(),
        labels: None,
    })
}

fn enum_column(source: usize, name: &str, labels: &str) -> Entry {
    Entry::Column(Column {
        source,
        spelled: spell(name),
        name: name.to_owned(),
        data_type: "order_status".to_owned(),
        labels: Some(labels.to_owned()),
    })
}

fn named(spelled: &str) -> Entry {
    let (schema, name) = spelled.split_once('.').unwrap_or(("public", spelled));
    Entry::Near(Named {
        schema: schema.to_owned(),
        name: name.trim_matches('"').to_owned(),
        spelled: spelled.to_owned(),
    })
}

fn listed(spelled: &str) -> Entry {
    Entry::Listed(spelled.to_owned())
}

fn no_relation(schema: Option<&str>, name: &str) -> Trouble {
    Trouble::NoRelation {
        schema: schema.map(str::to_owned),
        name: name.to_owned(),
    }
}

fn no_column(of: Option<&str>, name: &str) -> Trouble {
    Trouble::NoColumn {
        of: of.map(str::to_owned),
        name: typed(name),
    }
}

/// Refused at the `@`.
const JOINED: &str = "SELECT @1 FROM orders o JOIN app.users u ON u.id = o.user_id";

fn joined() -> Vec<Entry> {
    vec![
        column(0, "id", "bigint"),
        column(0, "user_id", "uuid"),
        column(0, "total", "double precision"),
        column(0, "created_at", "date"),
        column(1, "id", "uuid"),
        column(1, "email", "text"),
        column(1, "userName", "text"),
    ]
}

fn told(trouble: &Trouble, sql: &str, found: &[Entry]) -> (Vec<String>, String) {
    let advice = advise(trouble, &refused_at_mark(sql), found);
    (advice.near_misses, advice.hint)
}

#[test]
fn a_guess_is_answered_from_the_table_it_was_asked_of() {
    let (near, hint) = told(&no_column(Some("o"), "created_on"), JOINED, &joined());
    assert_eq!(near, ["created_at"]);
    assert_eq!(hint, "o has id, user_id, total, created_at");
    // Nothing is near: the table's columns are the answer.
    let (near, hint) = told(&no_column(Some("o"), "placed"), JOINED, &joined());
    assert!(near.is_empty(), "{near:?}");
    assert_eq!(hint, "o has id, user_id, total, created_at");
}

#[test]
fn one_letter_off_is_answered_by_the_name_alone() {
    let (near, hint) = told(&no_column(Some("u"), "emial"), JOINED, &joined());
    assert_eq!((near, hint), (vec!["email".to_owned()], String::new()));
    // Two, or a short name, could be another's.
    let (_, hint) = told(&no_column(Some("u"), "idd"), JOINED, &joined());
    assert!(hint.starts_with("u has id"), "{hint}");
}

#[test]
fn a_column_of_the_other_table_is_offered_by_that_tables_name() {
    let (near, hint) = told(&no_column(Some("o"), "email"), JOINED, &joined());
    assert_eq!((near, hint), (vec!["u.email".to_owned()], String::new()));
}

#[test]
fn a_name_that_lost_its_capitals_is_offered_quoted() {
    let (near, hint) = told(&no_column(None, "username"), JOINED, &joined());
    assert_eq!(near, [r#""userName""#]);
    assert_eq!(
        hint,
        r#"an unquoted name is read in lower case: write "userName""#
    );
    let missing = no_relation(None, "lineitems");
    let found = [named(r#"app."LineItems""#), named("orders")];
    let (near, hint) = told(&missing, "SELECT 1 FROM @LineItems", &found);
    assert_eq!(near, [r#"app."LineItems""#]);
    assert!(hint.ends_with(r#"write app."LineItems""#), "{hint}");
}

#[test]
fn a_string_in_double_quotes_and_an_output_name_are_recognised() {
    let quoted = Trouble::NoColumn {
        of: None,
        name: Name {
            quoted: true,
            ..typed("bob")
        },
    };
    let (near, hint) = told(&quoted, r#"SELECT 1 FROM orders WHERE x = @"bob""#, &[]);
    assert!(near.is_empty());
    assert!(
        hint.contains("a string is written in single quotes"),
        "{hint}"
    );

    let sql = "SELECT count(*) AS n FROM orders HAVING @n > 1";
    let (_, hint) = told(&no_column(None, "n"), sql, &[]);
    assert!(hint.starts_with("n is an output name"), "{hint}");
}

#[test]
fn a_cte_is_not_described_by_a_table() {
    // `orders` is read inside the CTE: nothing of it can be named outside.
    let sql = "WITH r AS (SELECT id FROM orders) SELECT @r.total FROM r";
    for of in [Some("r"), None] {
        let (near, hint) = told(&no_column(of, "total"), sql, &[]);
        assert!(near.is_empty(), "{near:?}");
        assert_eq!(
            hint,
            "r is a CTE, subquery or function: it has only the columns that returns"
        );
    }
    // Joined to the CTE it can.
    let sql = "WITH r AS (SELECT 1) SELECT @r.total FROM r JOIN orders o ON true";
    let total = Entry::Column(Column {
        source: 1,
        ..match column(1, "total", "bigint") {
            Entry::Column(column) => column,
            other => panic!("{other:?}"),
        }
    });
    let (near, hint) = told(&no_column(Some("r"), "total"), sql, &[total]);
    assert_eq!(near, ["o.total"]);
    assert!(hint.starts_with("r is a CTE"), "{hint}");
}

/// The reading missed what `x` is: that is no reason to offer other names.
#[test]
fn a_qualifier_that_was_not_read_is_answered_by_nothing() {
    let nothing = (Vec::new(), String::new());
    assert_eq!(
        told(&no_column(Some("x"), "email"), JOINED, &joined()),
        nothing
    );
    let sql = "SELECT 1 FROM t UNION SELECT 1 FROM t ORDER BY @emial";
    assert_eq!(told(&no_column(None, "emial"), sql, &[]), nothing);
}

/// A table around the query is offered by its name there, and says nothing of
/// what a bare name in the query is.
#[test]
fn a_table_of_the_query_around_is_named_by_its_alias() {
    let sql = "SELECT 1 FROM orders o WHERE EXISTS (SELECT 1 FROM app.users WHERE @x)";
    let found = [
        column(0, "email", "text"),
        column(1, "user_id", "uuid"),
        column(1, "total", "bigint"),
    ];
    let (near, hint) = told(&no_column(None, "user_idd"), sql, &found);
    assert_eq!((near, hint), (vec!["o.user_id".to_owned()], String::new()));
    let total = |chain: &[&str]| {
        Trouble::Mismatch(Operands {
            names: vec![chain.iter().map(|name| typed(name)).collect()],
            param: false,
        })
    };
    assert_eq!(
        told(&total(&["o", "total"]), sql, &found).1,
        "o.total is bigint"
    );
    assert_eq!(told(&total(&["total"]), sql, &found).1, "");
}

#[test]
fn an_ambiguous_column_is_offered_from_each_table() {
    let ambiguous = Trouble::Ambiguous {
        name: "id".to_owned(),
    };
    assert_eq!(told(&ambiguous, JOINED, &joined()).0, ["o.id", "u.id"]);
}

#[test]
fn a_missing_from_entry_is_answered_by_the_from_list() {
    let not_in_from = |called: &str| Trouble::NotInFrom {
        called: called.to_owned(),
    };
    let (near, hint) = told(&not_in_from("orders"), JOINED, &[]);
    assert!(near.is_empty(), "{near:?}");
    assert_eq!(hint, "FROM names: o, u");
    // Spelled as they stand there: a reserved word has its quotes.
    let sql = r#"SELECT 1 FROM "order", users WHERE @ordder.id = 1"#;
    let (near, hint) = told(&not_in_from("ordder"), sql, &[]);
    assert_eq!(near, [r#""order""#]);
    assert_eq!(hint, r#"FROM names: "order", users"#);
    // It is there, but not for a join's condition: the server tells that.
    let sql = "SELECT 1 FROM a, b JOIN c ON @a.x = c.x";
    assert_eq!(told(&not_in_from("a"), sql, &[]), (vec![], String::new()));
}

#[test]
fn a_relation_nothing_is_near_to_gets_the_list_when_it_is_short() {
    let missing = no_relation(None, "invoices");
    let sql = "SELECT 1 FROM @invoices";
    let few = [listed("orders"), listed("app.users"), named("offices")];
    let (told_near, hint) = told(&missing, sql, &few);
    assert!(told_near.is_empty(), "{told_near:?}");
    assert_eq!(hint, "the relations here: app.users, orders");
    let one_too_many: Vec<Entry> = (0..=MAX_LISTED)
        .map(|at| listed(&format!("t{at}")))
        .collect();
    assert_eq!(told(&missing, sql, &one_too_many).1, "");
    // It is no answer beside one that is.
    let found = [listed("orders"), listed("invoice"), named("invoice")];
    let answer = (vec!["invoice".to_owned()], String::new());
    assert_eq!(told(&missing, sql, &found), answer);
}

#[test]
fn of_two_as_near_the_schema_asked_for_comes_first() {
    let found = [named("app.users"), named("users"), named("crm.users")];
    let sql = "SELECT 1 FROM @crm.x";
    let (names, _) = told(&no_relation(Some("crm"), "user"), sql, &found);
    assert_eq!(names, ["crm.users", "app.users", "users"]);
    // The very name, in a schema that was not asked, beats a like one there.
    let found = [named("crm.invoice"), named("app.invoices")];
    let (names, _) = told(&no_relation(Some("crm"), "invoices"), sql, &found);
    assert_eq!(names, ["app.invoices", "crm.invoice"]);
}

#[test]
fn a_function_is_answered_by_its_signatures_and_the_types_it_was_given() {
    let arguments = Operands {
        names: vec![vec![typed("o"), typed("total")]],
        param: false,
    };
    let call = |name: &str| Trouble::NoFunction {
        name: name.to_owned(),
        arguments: arguments.clone(),
    };
    let mut found = joined();
    found.extend(["round", "found"].map(named));
    let (names, _) = told(&call("ruond"), JOINED, &found);
    assert_eq!(names.first().map(String::as_str), Some("round"));
    let signatures = ["round(numeric,integer)", "round(numeric)"];
    found.extend(signatures.map(|signature| Entry::Signature(signature.to_owned())));
    let (names, hint) = told(&call("round"), JOINED, &found);
    assert_eq!(names, ["round(numeric)", "round(numeric,integer)"]);
    assert_eq!(hint, "o.total is double precision");
}

/// Which type the placeholder needs is the operator's to say: that of no
/// column, nor one made up.
#[test]
fn a_mismatch_names_the_types_and_that_a_param_is_cast() {
    let operands = |names: &[&str]| Operands {
        names: names
            .iter()
            .map(|name| name.split('.').map(typed).collect())
            .collect(),
        param: true,
    };
    let cast = "a string in `params` is bound as text: cast its placeholder to the type the \
                other side needs, as in $1::<type>";
    let known = Trouble::Mismatch(operands(&["o.user_id", "and"]));
    let (_, hint) = told(&known, JOINED, &joined());
    assert_eq!(hint, format!("o.user_id is uuid; {cast}"));
    let (_, hint) = told(&Trouble::Mismatch(operands(&[])), "SELECT 1 @+ $1", &[]);
    assert_eq!(hint, cast);
}

#[test]
fn a_bad_enum_value_is_answered_by_the_labels() {
    let operands = |name: &str| Operands {
        names: vec![vec![typed(name)]],
        param: false,
    };
    let mut found = joined();
    found.push(enum_column(0, "status", "'new', 'paid'"));
    let (_, hint) = told(&Trouble::BadLiteral(operands("status")), JOINED, &found);
    assert_eq!(hint, "status takes 'new', 'paid'");
    let (_, hint) = told(&Trouble::BadLiteral(operands("total")), JOINED, &found);
    assert_eq!(hint, "total is double precision");
}

/// The most the catalog answers, all of it related to the longest name there
/// can be: worded where the refusal is answered, so it must be over at once.
#[test]
fn a_whole_answer_is_worded_at_once() {
    let name = format!("customer_{}", "ab".repeat(27));
    let found: Vec<Entry> = (0..MAX_COLUMNS)
        .map(|at| {
            column(
                at % 2,
                &format!("customer_{at:04}{}", "ba".repeat(25)),
                "text",
            )
        })
        .collect();
    let missing = no_column(Some("o"), &name);
    let started = Instant::now();
    let (near, _) = told(&missing, JOINED, &found);
    let took = started.elapsed();
    println!("{MAX_COLUMNS} columns worded in {took:?}");
    assert!(took < SOON && near.len() == 5, "{took:?}: {near:?}");
}
