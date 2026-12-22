//! BSON → JSON rendering for tool responses, read straight from the raw
//! bytes: a document is never decoded into an owned tree only to be copied
//! into another one. What it becomes is claimed before it is built, for a
//! null of 9 bytes becomes a value of 72.

use mongodb::bson::raw::{RawBsonRef, RawJavaScriptCodeWithScopeRef};
use mongodb::bson::{Bson, RawArray, RawDocument};
use serde_json::{Map, Value};

use super::super::adapter::ExecError;
use super::super::budget::{RowWeight, claims_of};
use super::super::weight::{all_to_measure, value_size};

/// Why a document was not rendered.
#[derive(Debug)]
pub(super) enum Unrendered {
    /// The result has no room left for it.
    TooLarge,
    Failed(ExecError),
}

impl From<ExecError> for Unrendered {
    fn from(err: ExecError) -> Self {
        Self::Failed(err)
    }
}

/// A place in a list or an object.
const NODE: usize = size_of::<Value>();

fn claim(weight: &mut RowWeight<'_>, bytes: usize, buffers: usize) -> Result<(), Unrendered> {
    if weight.charge_buffers(bytes, buffers) {
        Ok(())
    } else {
        Err(Unrendered::TooLarge)
    }
}

/// Convert a raw BSON document to a `serde_json::Value` using mongo's
/// relaxed extended JSON format. Plain scalars / arrays / docs map 1:1;
/// mongo-specific types (`ObjectId`, `Date`, `Decimal128`) render as the
/// standard `{ "$oid": ... }` / `{ "$date": ... }` shapes operators
/// expect — same rendering `mongosh` produces. Malformed BSON is the
/// driver's opaque failure.
pub(super) fn raw_to_json(
    raw: &RawDocument,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    claim(weight, NODE, 0)?;
    document_to_json(raw, weight)
}

/// [`raw_to_json`] for one value of a document.
pub(super) fn raw_value_to_json(
    raw: RawBsonRef<'_>,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    claim(weight, NODE, 0)?;
    value_to_json(raw, weight)
}

// From here on whoever has the place a value goes to has claimed it.

fn document_to_json(raw: &RawDocument, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    let fields = raw.iter_elements().count();
    claim(weight, fields * (size_of::<String>() + NODE), 1)?;
    let mut object = Map::with_capacity(fields);
    for element in raw {
        let (key, value) = element.map_err(|_| ExecError::Sql)?;
        claim(weight, key.as_str().len(), 1)?;
        object.insert(key.as_str().to_owned(), value_to_json(value, weight)?);
    }
    Ok(Value::Object(object))
}

/// A value that fails to serialize is an error, never a fabricated `null`
/// (which would read as a real BSON null). Every value that nests others —
/// documents, arrays, a code's scope — is walked here rather than by serde
/// because a JSON number cannot hold a NaN or an infinity: serde would render
/// one as `null`.
fn value_to_json(raw: RawBsonRef<'_>, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    match raw {
        RawBsonRef::Double(value) if value.is_finite() => Ok(Value::from(value)),
        RawBsonRef::Double(value) => claimed(non_finite_double(value), weight),
        RawBsonRef::String(text) => {
            claim(weight, text.len(), 1)?;
            Ok(Value::from(text))
        }
        RawBsonRef::Boolean(value) => Ok(Value::Bool(value)),
        RawBsonRef::Int32(value) => Ok(Value::from(value)),
        RawBsonRef::Int64(value) => Ok(Value::from(value)),
        RawBsonRef::Null => Ok(Value::Null),
        RawBsonRef::Document(document) => document_to_json(document, weight),
        RawBsonRef::Array(items) => array_to_json(items, weight),
        RawBsonRef::JavaScriptCodeWithScope(code) => code_to_json(code, weight),
        // One at a time and no larger than its bytes make it.
        other => claimed(scalar_to_json(other)?, weight),
    }
}

/// `value`, small or built by something that does not ask, once it has claimed
/// what it takes beside its place.
fn claimed(value: Value, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    claim(weight, value_size(&value) - NODE, claims_of(&value))?;
    Ok(value)
}

// The three below are split out of `value_to_json` so that a nesting level
// costs the stack only its own kind's frame.

fn array_to_json(items: &RawArray, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    let places = items.into_iter().count();
    claim(weight, places * NODE, 1)?;
    let mut rendered = Vec::with_capacity(places);
    for item in items {
        rendered.push(value_to_json(item.map_err(|_| ExecError::Sql)?, weight)?);
    }
    Ok(Value::Array(rendered))
}

/// Both parts are moved in: `json!` would serialize the rendered scope again,
/// once per nesting level.
fn code_to_json(
    code: RawJavaScriptCodeWithScopeRef<'_>,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    let keys = "$code".len() + "$scope".len();
    let places = 2 * (size_of::<String>() + NODE);
    claim(weight, places + keys + code.code.len(), 4)?;
    let scope = document_to_json(code.scope, weight)?;
    Ok(Value::Object(Map::from_iter([
        ("$code".to_owned(), Value::from(code.code)),
        ("$scope".to_owned(), scope),
    ])))
}

/// The types with an extended JSON wrapper of their own, which the driver's
/// serde impl spells.
fn scalar_to_json(raw: RawBsonRef<'_>) -> Result<Value, ExecError> {
    let value = Bson::try_from(raw).map_err(|_| ExecError::Sql)?;
    let mut value = serde_json::to_value(&value).map_err(|_| ExecError::Decode)?;
    all_to_measure(&mut value);
    Ok(value)
}

/// Extended JSON's spelling of a double JSON has no number for — the same in
/// the relaxed and the canonical format.
fn non_finite_double(value: f64) -> Value {
    let text = if value.is_nan() {
        "NaN"
    } else if value.is_sign_positive() {
        "Infinity"
    } else {
        "-Infinity"
    };
    let spelled = ("$numberDouble".to_owned(), Value::from(text));
    Value::Object(Map::from_iter([spelled]))
}

#[cfg(test)]
#[path = "bson_json_tests.rs"]
mod tests;
