use super::*;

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

fn relation(spelled: &str) -> Entry {
    let (schema, name) = spelled.split_once('.').unwrap_or(("public", spelled));
    Entry::Relation(Relation {
        schema: schema.to_owned(),
        name: name.trim_matches('"').to_owned(),
        spelled: spelled.to_owned(),
    })
}

fn no_relation(schema: Option<&str>, name: &str) -> Trouble {
    Trouble::NoRelation {
        schema: schema.map(str::to_owned),
        name: name.to_owned(),
    }
}

fn function(signature: &str) -> Entry {
    let name = signature.split('(').next().unwrap_or(signature);
    Entry::Function {
        signature: signature.to_owned(),
        name: name.to_owned(),
    }
}

fn no_column(of: Option<&str>, name: &str) -> Trouble {
    Trouble::NoColumn {
        of: of.map(str::to_owned),
        name: name.to_owned(),
        quoted: false,
    }
}

const JOINED: &str = "SELECT 1 FROM orders o JOIN app.users u ON u.id = o.user_id";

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
    let advice = advise(trouble, &Statement::read(sql), found);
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
    let found = [relation(r#"app."LineItems""#), relation("orders")];
    let (near, hint) = told(&missing, "SELECT 1 FROM LineItems", &found);
    assert_eq!(near, [r#"app."LineItems""#]);
    assert!(hint.ends_with(r#"write app."LineItems""#), "{hint}");
}

#[test]
fn a_string_in_double_quotes_and_an_output_name_are_recognised() {
    let quoted = Trouble::NoColumn {
        of: None,
        name: "bob".to_owned(),
        quoted: true,
    };
    let (near, hint) = told(&quoted, r#"SELECT 1 FROM orders WHERE x = "bob""#, &[]);
    assert!(near.is_empty());
    assert!(
        hint.contains("a string is written in single quotes"),
        "{hint}"
    );

    let sql = "SELECT count(*) AS n FROM orders HAVING n > 1";
    let (_, hint) = told(&no_column(None, "n"), sql, &[]);
    assert!(hint.starts_with("n is an output name"), "{hint}");
}

#[test]
fn a_cte_is_not_described_by_a_table() {
    let sql = "WITH r AS (SELECT id FROM orders) SELECT r.total FROM r";
    let (near, hint) = told(&no_column(Some("r"), "total"), sql, &joined()[..4]);
    assert_eq!(near, ["orders.total"]);
    assert!(
        hint.starts_with("r is a CTE, subquery or function"),
        "{hint}"
    );
    assert!(!hint.contains("orders has"), "{hint}");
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
    let trouble = Trouble::NotInFrom {
        called: "orders".to_owned(),
    };
    let (near, hint) = told(&trouble, JOINED, &[]);
    assert!(near.is_empty(), "{near:?}");
    assert_eq!(hint, "FROM names: o, u");
}

#[test]
fn a_relation_nothing_is_near_to_gets_the_list_when_it_is_short() {
    let missing = no_relation(None, "invoices");
    let few = [relation("orders"), relation("app.users")];
    let (near, hint) = told(&missing, "SELECT 1 FROM invoices", &few);
    assert!(near.is_empty());
    assert_eq!(hint, "the relations here: orders, app.users");
    let many: Vec<Entry> = (0..=MAX_LISTED)
        .map(|at| relation(&format!("t{at}")))
        .collect();
    let (_, hint) = told(&missing, "SELECT 1 FROM invoices", &many);
    assert!(hint.contains("describe_schema"), "{hint}");
    // The schema that was named is short enough to list.
    let asked = [&many[..], &few[..]].concat();
    let named = no_relation(Some("app"), "invoices");
    let (_, hint) = told(&named, "SELECT 1 FROM app.invoices", &asked);
    assert_eq!(hint, "the relations here: app.users");
}

#[test]
fn of_two_as_near_the_schema_asked_for_comes_first() {
    let found = [
        relation("app.users"),
        relation("users"),
        relation("crm.users"),
    ];
    let (near, _) = told(&no_relation(Some("crm"), "user"), "SELECT 1", &found);
    assert_eq!(near, ["crm.users", "app.users", "users"]);
    // The very name, in a schema that was not asked, beats a like one there.
    let found = [relation("crm.invoice"), relation("app.invoices")];
    let (near, _) = told(&no_relation(Some("crm"), "invoices"), "SELECT 1", &found);
    assert_eq!(near, ["app.invoices", "crm.invoice"]);
}

#[test]
fn a_function_is_answered_by_its_signatures_and_the_types_it_was_given() {
    let arguments = Operands {
        names: vec![vec!["o".to_owned(), "total".to_owned()]],
        param: false,
    };
    let call = |name: &str| Trouble::NoFunction {
        name: name.to_owned(),
        arguments: arguments.clone(),
    };
    let mut found = joined();
    found.extend(["round(numeric,integer)", "round(numeric)", "found(text)"].map(function));
    let (near, hint) = told(&call("round"), JOINED, &found);
    assert_eq!(near, ["round(numeric)", "round(numeric,integer)"]);
    assert_eq!(hint, "o.total is double precision");
    let (near, _) = told(&call("ruond"), JOINED, &found);
    assert_eq!(near.first().map(String::as_str), Some("round"));
}

#[test]
fn a_mismatch_names_the_types_and_how_a_param_is_cast() {
    let operands = Operands {
        names: vec![
            vec!["o".to_owned(), "user_id".to_owned()],
            vec!["and".to_owned()],
        ],
        param: true,
    };
    let (_, hint) = told(&Trouble::Mismatch(operands), JOINED, &joined());
    assert_eq!(
        hint,
        "o.user_id is uuid; a string in `params` is bound as text: cast its placeholder, \
         as in $1::uuid"
    );
}

#[test]
fn a_bad_enum_value_is_answered_by_the_labels() {
    let operands = |name: &str| Operands {
        names: vec![vec![name.to_owned()]],
        param: false,
    };
    let mut found = joined();
    found.push(enum_column(0, "status", "'new', 'paid'"));
    let (_, hint) = told(&Trouble::BadLiteral(operands("status")), JOINED, &found);
    assert_eq!(hint, "status takes 'new', 'paid'");
    let (_, hint) = told(&Trouble::BadLiteral(operands("total")), JOINED, &found);
    assert_eq!(hint, "total is double precision");
}
