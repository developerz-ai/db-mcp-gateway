//! The caller's params as the statement takes them.
//!
//! The JSON type says how a param is bound, but for one: an array is `jsonb`,
//! and an SQL array where the statement asks for that: cast to an array
//! (`$1::uuid[]`, `CAST($1 AS int[])`), or alone in `ANY ($1)` or `ALL ($1)`.
//! There `jsonb` is always refused, so nothing that runs is bound otherwise
//! than it reads. Read off the statement and not asked of the target: a write
//! is not described, and the question would cost it a round trip.

use std::collections::HashSet;

use serde_json::Value;
use sqlx::encode::IsNull;
use sqlx::error::BoxDynError;
use sqlx::postgres::types::Oid;
use sqlx::postgres::{PgArgumentBuffer, PgArguments, PgTypeInfo};
use sqlx::query::Query;
use sqlx::{Encode, Postgres, SqlSafeStr, Type};

use super::super::query::QueryParam;
use super::advice::scan::{Kind, Token, tokens};

/// One of the caller's params, as it is bound.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Param<'a> {
    Plain(&'a QueryParam),
    /// An array of nothing but integers.
    Integers(Vec<Option<i64>>),
    /// Any other, each element as text: Postgres casts an array of text to one
    /// of any type that can be written as text.
    Texts(Vec<Option<String>>),
}

/// `params` as `sql`, which has them as `$1..$n`, takes them.
pub(super) fn params_of<'a>(sql: &str, params: &'a [QueryParam]) -> Vec<Param<'a>> {
    let is_array = |param: &QueryParam| matches!(param, QueryParam::Json(Value::Array(_)));
    let arrays = if params.iter().any(is_array) {
        arrays_in(&tokens(sql))
    } else {
        HashSet::new()
    };
    let numbered = params.iter().zip(1..);
    numbered
        .map(|(param, number)| match param {
            QueryParam::Json(Value::Array(elements)) if arrays.contains(&number) => array(elements),
            _ => Param::Plain(param),
        })
        .collect()
}

fn array(elements: &[Value]) -> Param<'static> {
    let integers: Option<Vec<Option<i64>>> = elements
        .iter()
        .map(|element| match element {
            Value::Null => Some(None),
            _ => element.as_i64().map(Some),
        })
        .collect();
    match integers {
        Some(integers) if integers.iter().any(Option::is_some) => Param::Integers(integers),
        _ => Param::Texts(elements.iter().map(text).collect()),
    }
}

fn text(element: &Value) -> Option<String> {
    match element {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// The numbers of the placeholders that have to be SQL arrays.
fn arrays_in(tokens: &[Token]) -> HashSet<usize> {
    let placeholder = |(at, token): (usize, &Token)| match token.kind {
        Kind::Param(number) if is_array(tokens, at) => Some(number),
        _ => None,
    };
    tokens.iter().enumerate().filter_map(placeholder).collect()
}

/// Whether the placeholder at `at` stands where only an array can.
fn is_array(tokens: &[Token], at: usize) -> bool {
    let symbol = |at: usize, symbol| tokens.get(at).is_some_and(|t| t.is_symbol(symbol));
    // The word it is in the parentheses of.
    let of = match at.checked_sub(2) {
        Some(of) if symbol(at - 1, '(') => tokens.get(of),
        _ => None,
    };
    let of_one = |words: &[&str]| of.is_some_and(|of| words.iter().any(|word| of.is(word)));
    if symbol(at + 1, ')') {
        return of_one(&["any", "all", "some"]);
    }
    let cast = of_one(&["cast"]) && tokens.get(at + 1).is_some_and(|t| t.is("as"));
    if cast {
        is_array_type(&tokens[at + 2..])
    } else {
        symbol(at + 1, ':') && symbol(at + 2, ':') && is_array_type(&tokens[at + 3..])
    }
}

/// What may follow the first word of a type's name: `double precision`.
const LATER_WORDS: &[&str] = &["precision", "time", "varying", "with", "without", "zone"];

/// Whether `tokens` start with an array type: `uuid[]`, `app."Status"[]`,
/// `character varying(20)[]`.
fn is_array_type(tokens: &[Token]) -> bool {
    let named = |at: usize| tokens.get(at).is_some_and(|token| token.name().is_some());
    let symbol = |at: usize, symbol| tokens.get(at).is_some_and(|t| t.is_symbol(symbol));
    let later_word = |at: usize| {
        let token = tokens.get(at);
        token.is_some_and(|token| LATER_WORDS.iter().any(|word| token.is(word)))
    };
    if !named(0) {
        return false;
    }
    let mut at = 1;
    while symbol(at, '.') && named(at + 1) {
        at += 2;
    }
    while later_word(at) {
        at += 1;
    }
    if symbol(at, '(') {
        // Numbers and words, and no placeholder: what is read for one is not
        // read again for the next.
        let is_modifier = |token: &Token| {
            let sign = token.is_symbol(',') || token.is_symbol('-');
            sign || matches!(token.kind, Kind::Name(_) | Kind::Literal)
        };
        at += 1;
        while tokens.get(at).is_some_and(is_modifier) {
            at += 1;
        }
        return symbol(at, ')') && symbol(at + 1, '[');
    }
    symbol(at, '[')
}

/// `sql` with `binds`, then `params`, bound to its `$n` in that order.
pub(super) fn bound_query<'q>(
    sql: impl SqlSafeStr,
    binds: &'q [&'q str],
    params: &'q [Param<'q>],
) -> Query<'q, Postgres, PgArguments> {
    let mut query = sqlx::query(sql).persistent(false);
    for bind in binds {
        query = query.bind(*bind);
    }
    for param in params {
        query = bind_param(query, param);
    }
    query
}

/// The types [`bound_query`] binds `binds` and `params` with, in its order:
/// a statement prepared with them takes those binds unchanged.
pub(super) fn bound_types(binds: &[&str], params: &[Param<'_>]) -> Vec<PgTypeInfo> {
    let binds = binds.iter().map(|_| <&str as Type<Postgres>>::type_info());
    let params = params.iter().map(|param| match param {
        Param::Plain(QueryParam::Null) => UntypedNull::type_info(),
        Param::Plain(QueryParam::Bool(_)) => <bool as Type<Postgres>>::type_info(),
        Param::Plain(QueryParam::Int(_)) => <i64 as Type<Postgres>>::type_info(),
        Param::Plain(QueryParam::Float(_)) => <f64 as Type<Postgres>>::type_info(),
        Param::Plain(QueryParam::Text(_)) => <&str as Type<Postgres>>::type_info(),
        Param::Plain(QueryParam::Json(_)) => <Value as Type<Postgres>>::type_info(),
        Param::Integers(_) => <Vec<Option<i64>> as Type<Postgres>>::type_info(),
        Param::Texts(_) => <Vec<Option<String>> as Type<Postgres>>::type_info(),
    });
    binds.chain(params).collect()
}

fn bind_param<'q>(
    query: Query<'q, Postgres, PgArguments>,
    param: &'q Param<'q>,
) -> Query<'q, Postgres, PgArguments> {
    match param {
        Param::Plain(QueryParam::Null) => query.bind(UntypedNull),
        Param::Plain(QueryParam::Bool(value)) => query.bind(*value),
        Param::Plain(QueryParam::Int(value)) => query.bind(*value),
        Param::Plain(QueryParam::Float(value)) => query.bind(*value),
        Param::Plain(QueryParam::Text(value)) => query.bind(value.as_str()),
        Param::Plain(QueryParam::Json(value)) => query.bind(value),
        Param::Integers(elements) => query.bind(elements),
        Param::Texts(elements) => query.bind(elements),
    }
}

/// A NULL declared with type OID 0, "unspecified": the server infers the
/// type from the placeholder's use. Only a NULL may go untyped — it has no
/// bytes for the inferred type's binary input to misread.
struct UntypedNull;

impl Type<Postgres> for UntypedNull {
    fn type_info() -> PgTypeInfo {
        PgTypeInfo::with_oid(Oid(0))
    }
}

impl Encode<'_, Postgres> for UntypedNull {
    fn encode_by_ref(&self, _buf: &mut PgArgumentBuffer) -> Result<IsNull, BoxDynError> {
        Ok(IsNull::Yes)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// How the one param of `sql` is bound.
    fn bound(sql: &str, param: Value) -> String {
        let params = [QueryParam::Json(param)];
        format!("{:?}", params_of(sql, &params)[0])
    }

    #[test]
    fn an_array_is_one_where_the_statement_asks_for_one() {
        for sql in [
            "SELECT 1 FROM t WHERE id = ANY ($1::uuid[])",
            "SELECT 1 FROM t WHERE id = any(CAST($1 AS uuid[]))",
            "SELECT 1 FROM t WHERE id = any($1)",
            "SELECT 1 FROM t WHERE id <> ALL( $1 /* ids */ )",
            r#"SELECT $1::app."Order Status" []"#,
            "SELECT $1::character varying(20)[]",
            "SELECT $1::timestamp with time zone[]",
            "SELECT $1::text IS NULL OR tag = any($1::text[])",
            "SELECT $1::numeric(5, -2)[]",
        ] {
            assert_eq!(bound(sql, json!(["a"])), r#"Texts([Some("a")])"#, "{sql}");
        }
        for sql in [
            "SELECT jsonb_array_length($1)",
            "SELECT $1::jsonb -> 0, tags[1] FROM t",
            "SELECT $1::jsonb AND tags[1] = 'a' FROM t",
            "SELECT 1 FROM t WHERE doc @> $1",
            "SELECT any_of($1), '$1::text[]' -- = any($1)",
            "SELECT $1",
            "SELECT $1::a($1::b)[] FROM t",
            "SELECT $1::numeric(5",
        ] {
            assert!(bound(sql, json!(["a"])).starts_with("Plain("), "{sql}");
        }
        // Each by its own number, and only an array can be one.
        let params = [json!([1]), json!([1]), json!({"a": 1})].map(QueryParam::Json);
        let sql = "SELECT $2::int[], $1, $3::int[]";
        let bound = params_of(sql, &params);
        assert_eq!(bound[0], Param::Plain(&params[0]));
        assert_eq!(bound[1], Param::Integers(vec![Some(1)]));
        assert_eq!(bound[2], Param::Plain(&params[2]));
    }

    /// Of a type that is never closed, a scan to the end of the statement for
    /// each placeholder would be one of 64 KiB, ten thousand times.
    #[test]
    fn a_statement_full_of_placeholders_is_read_in_one_pass() {
        let sql = "$1::a(".repeat(64 * 1024 / 6);
        let started = std::time::Instant::now();
        assert!(bound(&sql, json!(["a"])).starts_with("Plain("));
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn integers_stay_integers_and_the_rest_is_text() {
        for (param, want) in [
            (json!([1, null, -2]), "Integers([Some(1), None, Some(-2)])"),
            (json!([1, 2.5]), r#"Texts([Some("1"), Some("2.5")])"#),
            (json!([true, null]), r#"Texts([Some("true"), None])"#),
            (json!([{"a": 1}]), r#"Texts([Some("{\"a\":1}")])"#),
            (json!([null]), "Texts([None])"),
            (json!([]), "Texts([])"),
        ] {
            assert_eq!(bound("SELECT $1::numeric[]", param), want);
        }
    }
}
