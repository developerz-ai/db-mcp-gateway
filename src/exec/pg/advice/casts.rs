//! Which cast mends a mismatch, from the types the server says it was given:
//! one it has, and none that can only fail on the rows.

use super::super::super::rejection::Given;
use super::sides::{EXPRESSION, List, Sides};

/// Told of two that had to be of one type, whatever those are.
pub(super) const UNLIKE: &str = "cast one to the other's type, or both to text";

/// What a mismatch is told: the types, and the cast. `sides` are what stands
/// around the place refused.
pub(super) fn mended(given: &Given, sides: &Sides) -> Vec<String> {
    let (types, mend) = match given {
        Given::Operator {
            left,
            symbol,
            right,
        } => match left {
            Some(left) => (
                format!("the types are {left} {symbol} {right}"),
                operator(left, symbol, right, sides),
            ),
            None => (format!("the type is {symbol} {right}"), None),
        },
        Given::Unlike(one, other) => (
            format!("the types are {one} and {other}"),
            Some(UNLIKE.to_owned()),
        ),
        Given::Condition(given) => (
            format!("a condition has to stand here, and this is {given}"),
            Some("compare it with something".to_owned()),
        ),
        Given::Assigned { column, value } => (
            format!("the column is {column}, the value {value}"),
            Some(format!("cast the value, as in x::{column}")),
        ),
        Given::Cast { from, to } => {
            let value = sides.left.as_deref().unwrap_or("x");
            (format!("{from} has no cast to {to}"), cast(from, to, value))
        }
        // Of these the signatures say more: see `call`.
        Given::Arguments(_) => return Vec::new(),
    };
    std::iter::once(types).chain(mend).collect()
}

/// Types told apart here; `Other` is a type of its own, as a uuid's or an
/// enum's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Text,
    Number,
    Json,
    Boolean,
    Time,
    /// A string whose type is not said.
    Unknown,
    Other,
}

fn family(name: &str) -> Family {
    match name {
        "text" | "character varying" | "character" | "name" => Family::Text,
        "smallint" | "integer" | "bigint" | "numeric" | "real" | "double precision" => {
            Family::Number
        }
        "json" | "jsonb" => Family::Json,
        "boolean" => Family::Boolean,
        "date" => Family::Time,
        _ if name.starts_with("timestamp") => Family::Time,
        "unknown" => Family::Unknown,
        _ => Family::Other,
    }
}

const MATCHES: &[&str] = &["~~", "~~*", "!~~", "!~~*", "~", "~*", "!~", "!~*"];
const COMPARES: &[&str] = &["=", "<>", "<", ">", "<=", ">="];
const CALCULATES: &[&str] = &["+", "-", "*", "/", "%"];
const READS_JSON: &[&str] = &["->", "->>", "#>", "#>>", "?", "?|", "?&", "@>", "@?", "@@"];

fn operator(left: &str, symbol: &str, right: &str, sides: &Sides) -> Option<String> {
    use Family::{Boolean, Json, Number, Other, Text, Time, Unknown};
    let (of_left, of_right) = (family(left), family(right));
    if sides.list == Some(List::Other) {
        return None;
    }
    if MATCHES.contains(&symbol) {
        return Some(match of_left {
            Text | Unknown => "a pattern is a string: put it in quotes".to_owned(),
            _ => format!("a pattern matches text: {}", sides.left_as("text")),
        });
    }
    if READS_JSON.contains(&symbol) && of_left == Text {
        return Some(format!(
            "only JSON is read so: {}. What ->> gave is text: write -> for each step but the last",
            sides.left_as("jsonb")
        ));
    }
    if left == "json" && !matches!(symbol, "->" | "->>" | "#>" | "#>>") {
        let cast = sides.left_as("jsonb");
        return Some(format!("jsonb has more operators than json: {cast}"));
    }
    if CALCULATES.contains(&symbol) {
        return match (of_left, of_right) {
            (Time, Number) => Some(format!(
                "a time is moved by an interval, as in {symbol} interval '7 days'"
            )),
            (Time, Text) => Some(format!("cast it: {}", sides.right_as("interval"))),
            (Text, _) => Some(format!("cast the text: {}", sides.left_as("numeric"))),
            (_, Text) => Some(format!("cast the text: {}", sides.right_as("numeric"))),
            _ => None,
        };
    }
    if symbol == "||" {
        let (left, right) = (sides.left_as("text"), sides.right_as("text"));
        return Some(format!("|| joins text: {left} || {right}"));
    }
    if !COMPARES.contains(&symbol) {
        return None;
    }
    match (of_left, of_right) {
        (Json, Json | Unknown) | (Unknown, Json) => None,
        (_, Json) if sides.list.is_some() => sides.right.as_ref().map(|param| {
            format!("an array in `params` is a list to = ANY ({param}), not to IN ({param})")
        }),
        (Json, _) => Some(json_value(right)),
        (_, Json) => Some(json_value(left)),
        (Text, Number) if sides.of_array => Some(sides.right_as("text")),
        // One with no name is most often written out.
        (Text, Number) if sides.right.is_none() => Some(in_quotes(&sides.left_as("numeric"))),
        (Number, Text) if sides.left.is_none() => Some(in_quotes(&sides.right_as("numeric"))),
        (Boolean, Number) | (Number, Boolean) => Some("compare with true or false".to_owned()),
        (Number | Time | Other, Text) => {
            Some(either(&sides.right_as(left), &sides.left_as("text")))
        }
        (Text, Number | Time | Other) => {
            Some(either(&sides.left_as(right), &sides.right_as("text")))
        }
        _ => None,
    }
}

/// The first can use an index, the second fits whatever the text holds.
fn either(to_the_type: &str, to_text: &str) -> String {
    format!("cast one side: {to_the_type}, or {to_text}")
}

fn json_value(to: &str) -> String {
    match family(to) {
        Family::Text => "take the value as text: doc ->> 'key', not doc -> 'key'".to_owned(),
        _ => format!("take the value as text and cast that: (doc ->> 'key')::{to}"),
    }
}

fn in_quotes(cast: &str) -> String {
    format!("put the number in quotes, or cast the text: {cast}")
}

fn cast(from: &str, to: &str, x: &str) -> Option<String> {
    use Family::{Json, Number, Time};
    let (element, to_array) = match to.strip_suffix("[]") {
        Some(element) => (element, true),
        None => (to, false),
    };
    Some(match (family(from), family(to)) {
        (Json, _) if to_array => {
            format!(
                "a JSON array is read element by element: \
                 ARRAY(SELECT {from}_array_elements_text({x})::{element})"
            )
        }
        (Json, _) => json_value(to),
        (_, Json) => format!("make JSON of it: to_jsonb({x})"),
        (Time, Number) => format!("take the seconds: extract(epoch FROM {x})"),
        (Number, Time) => format!("read it as seconds: to_timestamp({x})"),
        // Only the types of the caller's own schemas, enums above all, are
        // likely to share their values.
        _ if from.ends_with("[]") && to_array && family(element) == Family::Other => {
            format!("cast through text: {x}::text[]::{to}")
        }
        (Family::Other, Family::Other) if !to_array && !from.ends_with("[]") => {
            format!("cast through text: {x}::text::{to}")
        }
        _ => return None,
    })
}

/// What a function that has these `signatures` (`round(numeric,integer)`) is
/// told of the types it was `given`: which argument to cast, and to what.
/// `spelled` are the arguments that are one plain name.
pub(super) fn call(
    given: &[String],
    signatures: &[&str],
    spelled: &[Option<String>],
) -> Vec<String> {
    let types = format!("it was given ({})", given.join(", "));
    if let Some(signature) = signatures
        .iter()
        .find(|signature| is_reversed(given, signature))
    {
        return vec![types, format!("swap the arguments: {signature}")];
    }
    let fitting = signatures.iter().filter_map(|signature| {
        let wanted: Vec<&str> = parameters(signature)?.split(',').collect();
        let misfits = misfits(given, &wanted)?;
        let effort: u8 = misfits.iter().map(|(_, _, effort)| effort).sum();
        Some((misfits.len(), effort, *signature, misfits))
    });
    let mut fitting: Vec<_> = fitting.collect();
    fitting.sort();
    let Some((_, _, _, misfits)) = fitting.first() else {
        return vec![types];
    };
    let casts = misfits.iter().map(|(at, wanted, _)| {
        let argument = spelled.get(*at).cloned().flatten();
        let argument = argument.unwrap_or_else(|| EXPRESSION.to_owned());
        format!("cast argument {} to {wanted}: {argument}::{wanted}", at + 1)
    });
    std::iter::once(types).chain(casts).collect()
}

/// Whether the two arguments are those of `signature` the other way round. A
/// string fits too much to tell by.
fn is_reversed(given: &[String], signature: &str) -> bool {
    let wanted = parameters(signature).and_then(|listed| listed.split_once(','));
    let (Some((first, second)), [one, other]) = (wanted, given) else {
        return false;
    };
    let is_string = |name: &str| matches!(family(name), Family::Text | Family::Unknown);
    let telling = !(is_string(one) && is_string(other));
    telling && fits(one, second) && fits(other, first)
}

fn parameters(signature: &str) -> Option<&str> {
    let (_, listed) = signature.split_once('(')?;
    listed.strip_suffix(')')
}

/// The arguments that are not of the type `wanted`, by their place, with that
/// type and how far-fetched the cast is. `None` when a function that wants
/// these is not the one meant.
fn misfits<'w>(given: &[String], wanted: &[&'w str]) -> Option<Vec<(usize, &'w str, u8)>> {
    if given.len() != wanted.len() {
        return None;
    }
    let pairs = given.iter().zip(wanted).enumerate();
    pairs
        .filter(|(_, (given, wanted))| !fits(given, wanted))
        .map(|(at, (given, wanted))| Some((at, *wanted, effort(given, wanted)?)))
        .collect()
}

/// Whether the server takes one for the other by itself.
fn fits(given: &str, wanted: &str) -> bool {
    const NUMBERS: &[&str] = &[
        "smallint",
        "integer",
        "bigint",
        "numeric",
        "real",
        "double precision",
    ];
    let rank = |name: &str| NUMBERS.iter().position(|number| *number == name);
    let widens = rank(given)
        .zip(rank(wanted))
        .is_some_and(|(given, wanted)| given <= wanted);
    given == wanted
        || matches!(given, "unknown")
        || widens
        || (family(given) == Family::Text && wanted == "text")
        || (given == "date" && wanted.starts_with("timestamp"))
        || wanted == "\"any\""
}

/// How far-fetched it is to cast `given` to `wanted`, 0 being what is mostly
/// meant. `None` for a cast there is none for, or that would be a guess.
fn effort(given: &str, wanted: &str) -> Option<u8> {
    use Family::{Json, Number, Other, Text};
    let order: &[&str] = match family(given) {
        Text => &[
            "numeric",
            "jsonb",
            "json",
            "timestamp with time zone",
            "timestamp without time zone",
            "date",
        ],
        Json => &["jsonb", "json", "text", "numeric"],
        Number => &["numeric", "text"],
        Other if given.ends_with("[]") => &[],
        _ => &["text"],
    };
    let at = order.iter().position(|name| *name == wanted)?;
    u8::try_from(at).ok()
}

#[cfg(test)]
#[path = "casts_tests.rs"]
mod tests;
