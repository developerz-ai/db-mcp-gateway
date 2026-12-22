use std::time::{Duration, Instant};

use super::*;

/// For one statement at the length cap in a debug build on a loaded
/// machine.
pub(in super::super) const SOON: Duration = Duration::from_secs(1);

/// `head`, then as many different names as fit the guard's 64 KiB with
/// `tail`; none is a keyword, which would end the list.
pub(in super::super) fn at_the_cap(head: &str, tail: &str) -> String {
    let letters = || 'a'..='z';
    let names = letters()
        .flat_map(|a| letters().flat_map(move |b| letters().map(move |c| format!("{a}{b}{c}"))));
    let names = names
        .filter(|name| !is_keyword(name) && !matches!(name.as_str(), "and" | "end" | "not"))
        .map(|name| format!(",{name}"));
    let room = 64 * 1024 - head.len() - tail.len();
    let names: String = names.take(room / 4).collect();
    format!("{head}{names}{tail}")
}

/// `sql` without its `@`, refused where that stands.
pub(in super::super) fn refused_at_mark(sql: &str) -> Statement {
    let mark = sql.find('@').expect("a mark");
    let position = sql[..mark].chars().count() + 1;
    let read = Statement::read(&sql.replacen('@', "", 1), position);
    assert!(read.refused.is_some(), "no token at the mark: {sql}");
    read
}

fn dotted(names: &[Chain]) -> Vec<String> {
    let names = names.iter();
    names
        .map(|chain| {
            chain
                .iter()
                .map(Name::spelled)
                .collect::<Vec<_>>()
                .join(".")
        })
        .collect()
}

#[test]
fn operands_are_those_of_the_comparison_pointed_at() {
    for (sql, names, param) in [
        (
            "SELECT a FROM t WHERE x = 1 AND o.user_id @= $1 OR y = 2",
            vec!["o.user_id"],
            true,
        ),
        (
            "SELECT a FROM t WHERE (lower(status) IN ('new', @'zzz')) ORDER BY b",
            vec!["status"],
            false,
        ),
        (
            "SELECT round(@avg(o.total), 2), b FROM o",
            vec!["o.total"],
            false,
        ),
        (
            "SELECT 1 FROM a JOIN b ON a.x @= b.y WHERE c",
            vec!["a.x", "b.y"],
            false,
        ),
        // `NOT` belongs to the operator behind it, or to the comparison.
        (
            "SELECT 1 FROM t WHERE a AND status NOT IN ('new', @'bogus')",
            vec!["status"],
            false,
        ),
        (
            "SELECT 1 FROM t WHERE a AND total NOT BETWEEN @'x' AND 5",
            vec!["total"],
            false,
        ),
        (
            "SELECT 1 FROM t WHERE a AND id NOT LIKE @'x'",
            vec!["id"],
            false,
        ),
        (
            "SELECT 1 FROM t WHERE a = b AND NOT status = @'x'",
            vec!["status"],
            false,
        ),
        // Nor are those of a query it is compared with.
        (
            "SELECT 1 FROM t WHERE a @= (SELECT max(b) FROM u WHERE c = $1) + d",
            vec!["a", "d"],
            false,
        ),
        // Another branch of the CASE, and a type, are none of it.
        (
            "SELECT CASE WHEN status = 'new' THEN @'x'::int ELSE id END",
            vec![],
            false,
        ),
        ("SELECT 1 FROM t WHERE at::date @= $1", vec!["at"], true),
    ] {
        let statement = refused_at_mark(sql);
        let (got, got_param) = statement.operands(statement.refused.expect("a token"));
        assert_eq!(
            (dotted(&got), got_param),
            (names.into_iter().map(str::to_owned).collect(), param),
            "{sql}"
        );
    }
}

/// As many names as a statement at the guard's length cap has room for,
/// compared pair by pair, took a worker seconds in any build.
#[test]
fn the_longest_list_of_operands_is_read_soon() {
    let statement = refused_at_mark(&at_the_cap("SELECT coalesce(@'x'::int", ""));
    let started = Instant::now();
    let (names, param) = statement.operands(3);
    assert!(started.elapsed() < SOON, "{:?}", started.elapsed());
    assert_eq!((names.len(), param), (MAX_NAMES, false));
    // A placeholder past the last name taken still counts.
    let statement = refused_at_mark(&at_the_cap("SELECT coalesce(@'x'::int", ", $1)"));
    assert!(statement.operands(3).1);
}

#[test]
fn a_position_is_counted_in_characters() {
    let sql = "SELECT 'é', bad FROM t";
    let read = |position: usize| Statement::read(sql, position);
    let statement = read(13);
    let at = statement.refused.expect("a token");
    assert_eq!(dotted(&[statement.chain(at).0]), ["bad"]);
    assert_eq!(read(14).refused, None);
    assert_eq!(read(0).refused, None);
    assert_eq!(read(100).refused, None);
}

#[test]
fn a_name_with_a_part_not_known_is_none() {
    let chain = |sql: &str| {
        let (parts, after) = Statement::read(sql, 1).chain(0);
        (dotted(&[parts]), after)
    };
    assert_eq!(chain("a.b.c d"), (vec!["a.b.c".to_owned()], 5));
    assert_eq!(chain("a.*"), (vec!["a".to_owned()], 1));
    assert_eq!(chain(r#"a.U&"b" d"#), (vec![String::new()], 3));
}

#[test]
fn an_output_name_is_one_of_the_query_pointed_into() {
    for (sql, named) in [
        ("SELECT count(*) AS n FROM t HAVING (@n > 1)", true),
        // A table's alias, a type, and what other queries name.
        ("SELECT 1 FROM t AS n WHERE @n > 1", false),
        ("SELECT cast(a AS n) FROM t WHERE @n > 1", false),
        ("SELECT (SELECT 1 AS n) FROM t WHERE @n > 1", false),
        (
            "WITH r AS (SELECT 1 AS n) SELECT 1 FROM t WHERE @n > 1",
            false,
        ),
        ("SELECT 1 AS n UNION SELECT 2 FROM t WHERE @n > 1", false),
    ] {
        assert_eq!(refused_at_mark(sql).names_output("n"), named, "{sql}");
    }
}
