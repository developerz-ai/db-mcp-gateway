use super::*;

fn events() -> Costliest {
    Costliest {
        name: "public.events".to_owned(),
        whole: true,
        size: Some(48_213_400.0),
        runs: 1.0,
        rows: 12.0,
        indexes: vec!["(created_at)".to_owned(), "(account_id, day)".to_owned()],
    }
}

#[test]
fn the_table_is_told_with_what_a_filter_there_could_use() {
    let told = |costliest: Costliest| costliest.told().expect("something to tell");
    assert_eq!(
        told(events()),
        "it reads all of public.events (about 48 million rows); filter on an indexed column, \
         the first of any of these: (created_at), (account_id, day)"
    );
    let unknown = Costliest {
        size: None,
        indexes: Vec::new(),
        ..events()
    };
    assert_eq!(
        told(unknown),
        "it reads all of public.events; there is no index on it for a filter to use"
    );
    let again = Costliest {
        size: Some(1_234.0),
        runs: 500.0,
        ..events()
    };
    assert!(
        told(again).starts_with(
            "it reads all of public.events (about 1.2 thousand rows) about 500 times; "
        ),
    );
    let by_index = Costliest {
        whole: false,
        rows: 3e6,
        ..events()
    };
    assert_eq!(
        told(by_index),
        "it spends its time in public.events, of which it reads about 3 million rows by an \
         index; filter on more of an index: (created_at), (account_id, day)"
    );
}

/// A `pg_sleep` for each row of a small table, say.
#[test]
fn a_small_table_is_not_what_took_the_time() {
    let small = Costliest {
        size: Some(500.0),
        ..events()
    };
    assert_eq!(small.told(), None);
    let looked_up = Costliest {
        whole: false,
        ..events()
    };
    assert_eq!(looked_up.told(), None);
}

#[test]
fn a_name_that_could_end_its_string_is_not_asked() {
    let scan = |relation: &str| Scan {
        schema: "app".to_owned(),
        relation: relation.to_owned(),
        share: 1.0,
        whole: true,
        runs: 1.0,
        rows: 1.0,
    };
    assert!(
        question(&[scan("orders")])
            .is_some_and(|sql| sql.contains("('app'::name, 'orders'::name, 1::"))
    );
    assert_eq!(question(&[scan("orders"), scan("o'rders")]), None);
    assert_eq!(question(&[]), None);
}
