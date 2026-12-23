use proptest::prelude::*;

use super::super::scan::tokens;
use super::*;

/// The table `name`, as a statement writes it.
fn source(name: &str) -> Source {
    let names: Vec<Name> = tokens(name)
        .iter()
        .filter_map(|token| token.name().cloned())
        .collect();
    Source {
        called: names[0].clone(),
        relation: Some(names),
    }
}

#[test]
fn a_name_that_could_end_its_string_is_not_asked() {
    for hostile in ["x'; SELECT 1 --", "x\\", "x\n", "\0"] {
        assert_eq!(columns(&[source(&format!("\"{hostile}\""))]), None);
        assert_eq!(signatures(hostile), None, "{hostile:?}");
        assert_eq!(functions(hostile), None, "{hostile:?}");
        assert!(relations(None, hostile).is_empty(), "{hostile:?}");
        assert!(relations(Some(hostile), "x").is_empty(), "{hostile:?}");
    }
    let sources = [source(r#""a'b""#), source(r#"app."My ""T""""#)];
    let sql = columns(&sources).expect("one of them");
    assert!(
        sql.contains("FROM (VALUES (1, (SELECT ") && sql.contains(r#"= 'My "T"' AND"#),
        "{sql}"
    );
}

/// Its columns are in no catalog, and a table can have its name.
#[test]
fn a_source_that_is_no_table_is_not_asked() {
    let derived = Source {
        relation: None,
        ..source("orders")
    };
    assert_eq!(columns(&[derived]), None);
}

proptest! {
    /// Whatever stands between the quotes of a literal, it holds neither
    /// a quote nor a backslash.
    #[test]
    fn a_literal_is_one_string(name in "\\PC{0,20}|['\\\\\"a-z]{0,8}") {
        if let Some(sql) = literal(&name) {
            let inner = &sql[1..sql.len() - 1];
            prop_assert!(!inner.contains(['\'', '\\']), "{}", sql);
        }
    }
}
