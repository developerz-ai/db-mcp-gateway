//! BSON → JSON rendering for tool responses, read straight from the raw
//! bytes: a document is never decoded into an owned tree only to be copied
//! into another one. What it becomes is claimed before it is built, for a
//! null of 9 bytes becomes a value of 72.

use std::fmt::{self, Write as _};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use mongodb::bson::raw::{RawBinaryRef, RawBsonRef, RawJavaScriptCodeWithScopeRef};
use mongodb::bson::spec::BinarySubtype;
use mongodb::bson::{Bson, Document, JavaScriptCodeWithScope, RawArray, RawBson, RawDocument};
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

/// The same for a value the driver has decoded. It is used up: its text and
/// its keys are moved, and nothing is written out as BSON again.
pub(super) fn decoded_to_json(
    value: Bson,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    claim(weight, NODE, 0)?;
    owned_to_json(value, weight)
}

// From here on whoever has the place a value goes to has claimed it.

fn owned_to_json(value: Bson, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    let flat = match value {
        Bson::Document(document) => return owned_document_to_json(document, weight),
        Bson::Array(items) => return owned_array_to_json(items, weight),
        Bson::JavaScriptCodeWithScope(code) => return owned_code_to_json(code, weight),
        Bson::String(text) => {
            claim(weight, text.len(), 1)?;
            return Ok(Value::String(text));
        }
        // Moved: only what nests others would be written out again.
        flat => RawBson::try_from(flat).map_err(|_| ExecError::Decode)?,
    };
    value_to_json(flat.as_raw_bson_ref(), weight)
}

fn owned_document_to_json(
    document: Document,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    let fields = document.len();
    claim(weight, fields * (size_of::<String>() + NODE), 1)?;
    let mut object = Map::with_capacity(fields);
    for (key, value) in document {
        claim(weight, key.len(), 1)?;
        object.insert(key, owned_to_json(value, weight)?);
    }
    Ok(Value::Object(object))
}

fn owned_array_to_json(items: Vec<Bson>, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    claim(weight, items.len() * NODE, 1)?;
    let mut rendered = Vec::with_capacity(items.len());
    for item in items {
        rendered.push(owned_to_json(item, weight)?);
    }
    Ok(Value::Array(rendered))
}

fn owned_code_to_json(
    code: JavaScriptCodeWithScope,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    claim_code(&code.code, weight)?;
    let scope = owned_document_to_json(code.scope, weight)?;
    Ok(object([("$code", code.code.into()), ("$scope", scope)]))
}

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
        RawBsonRef::Double(value) => claimed(non_finite_double(value), 0, weight),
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
        RawBsonRef::Binary(binary) => binary_to_json(binary, weight),
        other => scalar_to_json(other, weight),
    }
}

/// `value`, which is small beside the `before` bytes of it that were claimed
/// before it was made, once it has claimed the rest of what it takes.
fn claimed(value: Value, before: usize, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    claim(
        weight,
        (value_size(&value) - NODE).saturating_sub(before),
        claims_of(&value),
    )?;
    Ok(value)
}

// The rest is split out of `value_to_json` so that a nesting level costs the
// stack only its own kind's frame.

/// As the driver's serde impl spells one: of the generic kind it lists the
/// bytes, each a number that takes 72, and any other it encodes.
fn binary_to_json(
    binary: RawBinaryRef<'_>,
    weight: &mut RowWeight<'_>,
) -> Result<Value, Unrendered> {
    let bytes = binary.bytes;
    if binary.subtype == BinarySubtype::Generic {
        claim(weight, bytes.len() * NODE, 1)?;
        return Ok(bytes.iter().copied().map(Value::from).collect());
    }
    let encoded = base64::encoded_len(bytes.len(), true).ok_or(Unrendered::TooLarge)?;
    claim(weight, encoded, 0)?;
    let subtype = format!("{:02x}", u8::from(binary.subtype));
    let body = object([
        ("base64", STANDARD.encode(bytes).into()),
        ("subType", subtype.into()),
    ]);
    claimed(object([("$binary", body)]), encoded, weight)
}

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
    claim_code(code.code, weight)?;
    let scope = document_to_json(code.scope, weight)?;
    Ok(object([("$code", code.code.into()), ("$scope", scope)]))
}

/// All of a code with a scope but the scope.
fn claim_code(code: &str, weight: &mut RowWeight<'_>) -> Result<(), Unrendered> {
    let keys = "$code".len() + "$scope".len();
    let places = 2 * (size_of::<String>() + NODE);
    claim(weight, places + keys + code.len(), 4)
}

/// The types with an extended JSON wrapper of their own, which the driver's
/// serde impl spells. Their text can be most of a document, and is claimed
/// before it is copied; what is left are a few dozen bytes.
fn scalar_to_json(raw: RawBsonRef<'_>, weight: &mut RowWeight<'_>) -> Result<Value, Unrendered> {
    let text = match raw {
        RawBsonRef::JavaScriptCode(text) | RawBsonRef::Symbol(text) => text.len(),
        RawBsonRef::RegularExpression(regex) => {
            regex.pattern.as_str().len() + regex.options.as_str().len()
        }
        RawBsonRef::DbPointer(_) => printed_len(&raw),
        _ => 0,
    };
    claim(weight, text, 0)?;
    let mut value = serde_json::to_value(raw).map_err(|_| ExecError::Decode)?;
    all_to_measure(&mut value);
    claimed(value, text, weight)
}

/// How long `raw` is when printed, which is not shorter than any text in it:
/// for a type that does not give its own away.
fn printed_len(raw: &RawBsonRef<'_>) -> usize {
    struct Length(usize);
    impl fmt::Write for Length {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.0 += text.len();
            Ok(())
        }
    }
    let mut length = Length(0);
    // Neither fails: nothing is written anywhere.
    let _ = write!(length, "{raw:?}");
    length.0
}

/// An object made to measure.
fn object<const N: usize>(fields: [(&str, Value); N]) -> Value {
    let fields = fields.map(|(key, value)| (key.to_owned(), value));
    Value::Object(Map::from_iter(fields))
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
    object([("$numberDouble", text.into())])
}

#[cfg(test)]
#[path = "bson_json_tests.rs"]
mod tests;
