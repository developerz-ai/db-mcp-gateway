//! The caller's params as the statement takes them.
//!
//! The JSON type says how a param is bound, but for one: an array is `jsonb`,
//! and an SQL array where the statement asks for that: cast to an array
//! (`$1::uuid[]`, `CAST($1 AS int[])`), or alone in `ANY ($1)` or `ALL ($1)`.
//! There `jsonb` is always refused, so nothing that runs is bound otherwise
//! than it reads. Read off the statement and not asked of the target: a write
//! is not described, and the question would cost it a round trip. It is asked
//! only of what an array with nothing in it is compared with ([`typed`]).
//!
//! [`typed`]: super::describe::typed

use std::collections::HashMap;

use serde_json::Value;
use sqlx::postgres::{PgArguments, PgTypeInfo};
use sqlx::query::Query;
use sqlx::{Postgres, SqlSafeStr, Type};

use super::super::query::QueryParam;
use super::advice::scan::{Kind, Token, tokens};

#[path = "params_nulls.rs"]
mod nulls;
pub(super) use nulls::NullArray;
use nulls::UntypedNull;

/// One of the caller's params, as it is bound.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Param<'a> {
    Plain(&'a QueryParam),
    /// An array of nothing but integers.
    Integers(Vec<Option<i64>>),
    /// Any other, each element as text: Postgres casts an array of text to one
    /// of any type that can be written as text.
    Texts(Vec<Option<String>>),
    /// So many NULLs and nothing else, or nothing at all, compared with what
    /// alone says of which type they are.
    Nulls(usize),
    /// The same, of the type Postgres takes it for.
    NullsOf(NullArray),
}

impl Param<'_> {
    pub(super) fn is_untyped(&self) -> bool {
        matches!(self, Self::Nulls(_))
    }

    /// The type to ask for it with: for an untyped one Postgres answers which
    /// it takes.
    pub(super) fn asked_type(&self) -> PgTypeInfo {
        match self {
            Self::Nulls(_) => UntypedNull::type_info(),
            other => other.bound_type(),
        }
    }

    fn bound_type(&self) -> PgTypeInfo {
        match self {
            Self::Plain(QueryParam::Null) => UntypedNull::type_info(),
            Self::Plain(QueryParam::Bool(_)) => <bool as Type<Postgres>>::type_info(),
            Self::Plain(QueryParam::Int(_)) => <i64 as Type<Postgres>>::type_info(),
            Self::Plain(QueryParam::Float(_)) => <f64 as Type<Postgres>>::type_info(),
            Self::Plain(QueryParam::Text(_)) => <&str as Type<Postgres>>::type_info(),
            Self::Plain(QueryParam::Json(_)) => <Value as Type<Postgres>>::type_info(),
            Self::Integers(_) => <Vec<Option<i64>> as Type<Postgres>>::type_info(),
            Self::Texts(_) | Self::Nulls(_) => <Vec<Option<String>> as Type<Postgres>>::type_info(),
            Self::NullsOf(nulls) => nulls.array.clone(),
        }
    }
}

/// Where a statement has one of its placeholders.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Places {
    /// Cast to an array type.
    cast: bool,
    /// Alone in `ANY`, `ALL` or `SOME`.
    compared: bool,
    /// Where an array need not stand.
    elsewhere: bool,
}

/// `params` as `sql`, which has them as `$1..$n`, takes them.
pub(super) fn params_of<'a>(sql: &str, params: &'a [QueryParam]) -> Vec<Param<'a>> {
    let is_array = |param: &QueryParam| matches!(param, QueryParam::Json(Value::Array(_)));
    let places = if params.iter().any(is_array) {
        places_in(&tokens(sql))
    } else {
        HashMap::new()
    };
    let numbered = params.iter().zip(1..);
    numbered
        .map(|(param, number)| match (param, places.get(&number)) {
            (QueryParam::Json(Value::Array(elements)), Some(places))
                if places.cast || places.compared =>
            {
                array(elements, *places)
            }
            _ => Param::Plain(param),
        })
        .collect()
}

fn array(elements: &[Value], places: Places) -> Param<'static> {
    let asked = places.compared && !places.elsewhere;
    if asked && elements.iter().all(Value::is_null) {
        return Param::Nulls(elements.len());
    }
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

/// Where `tokens` have each placeholder, by its number.
fn places_in(tokens: &[Token]) -> HashMap<usize, Places> {
    let mut found: HashMap<usize, Places> = HashMap::new();
    for (at, token) in tokens.iter().enumerate() {
        if let Kind::Param(number) = token.kind {
            let places = found.entry(number).or_default();
            if is_compared(tokens, at) {
                places.compared = true;
            } else if is_cast_to_array(tokens, at) {
                places.cast = true;
            } else {
                places.elsewhere = true;
            }
        }
    }
    found
}

/// Whether the placeholder at `at` is in parentheses behind one of `words`.
fn is_opened_by(tokens: &[Token], at: usize, words: &[&str]) -> bool {
    let of = at.checked_sub(2).filter(|_| tokens[at - 1].is_symbol('('));
    of.is_some_and(|of| words.iter().any(|word| tokens[of].is(word)))
}

fn is_compared(tokens: &[Token], at: usize) -> bool {
    let closed = tokens.get(at + 1).is_some_and(|t| t.is_symbol(')'));
    closed && is_opened_by(tokens, at, &["any", "all", "some"])
}

fn is_cast_to_array(tokens: &[Token], at: usize) -> bool {
    let symbol = |at: usize, symbol| tokens.get(at).is_some_and(|t| t.is_symbol(symbol));
    if is_opened_by(tokens, at, &["cast"]) && tokens.get(at + 1).is_some_and(|t| t.is("as")) {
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
    let params = params.iter().map(Param::bound_type);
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
        Param::Nulls(count) => query.bind(vec![None::<String>; *count]),
        Param::NullsOf(nulls) => query.bind(nulls),
    }
}

#[cfg(test)]
#[path = "params_tests.rs"]
mod tests;
