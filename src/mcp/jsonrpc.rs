//! JSON-RPC 2.0 framing for the MCP transport — the request/response envelope
//! every MCP message rides in. Pure data + (de)serialization, no I/O.

use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use serde_json::value::RawValue;

use super::answer::{AnswerText, Frame};
use super::protocol::{CallToolResult, TextContent};

/// The only JSON-RPC version we accept or emit.
pub const JSONRPC_VERSION: &str = "2.0";

// Standard JSON-RPC 2.0 error codes.
pub const PARSE_ERROR: i32 = -32700;
pub const INVALID_REQUEST: i32 = -32600;
pub const METHOD_NOT_FOUND: i32 = -32601;
pub const INVALID_PARAMS: i32 = -32602;
pub const INTERNAL_ERROR: i32 = -32603;
/// Implementation-defined server error (JSON-RPC reserves -32000..-32099):
/// the request was shed by a concurrency budget; `data.code` says which.
pub const SERVER_OVERLOADED: i32 = -32000;

/// The JSON-RPC `id` member as observed on the wire.
///
/// A plain `Option<Value>` conflates two very different cases that MCP
/// treats separately:
/// - `Absent`: the `id` member was omitted — a JSON-RPC notification
///   (no response expected).
/// - `Null`: `"id": null` was explicitly present — invalid per MCP
///   (requests require a non-null id) and discouraged by JSON-RPC 2.0
///   (`SHOULD NOT` be null). Treated as an invalid request, never as a
///   notification.
/// - `Present`: any other JSON value. MCP defines `RequestId` as
///   `string | number`, so booleans / arrays / objects / fractional
///   numbers are still parsed into `Present` but rejected as
///   `invalid_request` at the transport boundary via
///   [`RequestId::is_invalid_type`]. The invalid value is preserved so
///   the error response can echo it back verbatim.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RequestId {
    #[default]
    Absent,
    Null,
    Present(Value),
}

impl RequestId {
    /// True only when the `id` member was omitted — the sole case that
    /// makes a message a JSON-RPC notification. Explicit null is not a
    /// notification; it is an invalid request.
    pub fn is_notification(&self) -> bool {
        matches!(self, RequestId::Absent)
    }

    /// True when `id` was present but explicitly `null` — invalid per
    /// MCP (§ requests require a non-null id).
    pub fn is_null(&self) -> bool {
        matches!(self, RequestId::Null)
    }

    /// True when `id` is `Present` with a JSON type MCP doesn't accept.
    ///
    /// MCP's `RequestId` is `string | number`; JSON-RPC 2.0 also says
    /// numbers `SHOULD NOT` be fractional. Booleans, arrays, objects, and
    /// fractional numbers therefore reach this method as `true`, and the
    /// transport rejects them with `invalid_request` before any
    /// method-specific work (mirrors `is_null` — both are "the parser
    /// accepted it, but the protocol doesn't"). Very large integers that
    /// overflow both `i64` and `u64` deserialize as `f64` and are also
    /// treated as fractional here; no real client uses ids that big.
    pub fn is_invalid_type(&self) -> bool {
        match self {
            RequestId::Present(Value::String(_)) => false,
            RequestId::Present(Value::Number(n)) => !(n.is_i64() || n.is_u64()),
            RequestId::Present(_) => true,
            _ => false,
        }
    }

    /// Id value to echo in a response envelope. Absent/Null both collapse
    /// to `Value::Null`, which is what JSON-RPC 2.0 mandates for error
    /// responses to requests whose id could not be determined.
    pub fn response_id(&self) -> Value {
        match self {
            RequestId::Present(v) => v.clone(),
            _ => Value::Null,
        }
    }
}

impl<'de> Deserialize<'de> for RequestId {
    /// Serde default is only invoked when the field is absent, so any call
    /// into this deserializer means the `id` member was present. Null vs.
    /// value must then be distinguished by the payload itself.
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match Value::deserialize(deserializer)? {
            Value::Null => RequestId::Null,
            other => RequestId::Present(other),
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    /// `Absent` for notifications, `Null` for the invalid `"id": null`
    /// case, `Present(v)` for real requests. See [`RequestId`].
    #[serde(default)]
    pub id: RequestId,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

impl Request {
    pub fn is_notification(&self) -> bool {
        self.id.is_notification()
    }
}

#[derive(Debug, Serialize)]
pub struct Response {
    pub jsonrpc: &'static str,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Payload>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorObject>,
}

/// The `result` member of a [`Response`].
#[derive(Debug)]
pub enum Payload {
    /// Already-serialised JSON, rendered once.
    Json(Box<RawValue>),
    /// A tool's successful result, which can be large: the transport renders
    /// it as it is sent ([`Response::into_frames`]).
    Tool(AnswerText),
}

impl Serialize for Payload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Json(json) => json.serialize(serializer),
            Self::Tool(text) => CallToolResult {
                content: vec![TextContent::new(text.text())],
                is_error: false,
            }
            .serialize(serializer),
        }
    }
}

/// A tool result without its text, up to the text's closing quote.
const EMPTY_TEXT: &str = "\"text\":\"\"";

impl Response {
    /// A tool's successful result.
    pub fn tool(id: Value, text: AnswerText) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: Some(Payload::Tool(text)),
            error: None,
        }
    }

    /// The bytes [`Serialize`] makes of this, their number first. A tool's
    /// result is rendered frame by frame, and given back frame by frame.
    pub fn into_frames(
        mut self,
    ) -> Result<(usize, impl Iterator<Item = Frame>), serde_json::Error> {
        let text = match &mut self.result {
            Some(Payload::Tool(text)) => std::mem::take(text),
            _ => AnswerText::default(),
        };
        let envelope = serde_json::to_string(&self)?;
        let held = text.held_bytes();
        let (bytes, frames) = text.into_frames();
        // Where the text goes: behind the opening quote. The sequence cannot
        // be the caller's, whose id has its quotes escaped. An envelope without
        // it is the whole answer.
        let at = envelope
            .rfind(EMPTY_TEXT)
            .map_or(envelope.len(), |at| at + EMPTY_TEXT.len() - 1);
        let (head, tail) = envelope.split_at(at);
        let end = |end: &str, left| {
            let bytes = end.as_bytes().to_vec();
            Some(Frame { bytes, left }).filter(|frame| !frame.bytes.is_empty())
        };
        let (head, tail) = (end(head, held), end(tail, 0));
        let whole = envelope.len() + bytes;
        Ok((whole, head.into_iter().chain(frames).chain(tail)))
    }

    /// Build a success response, serializing `value`. Serialization of our static
    /// payloads can't realistically fail; if it ever did we degrade to an internal
    /// error rather than `unwrap`-ing and panicking the worker.
    pub fn result<T: Serialize>(id: Value, value: &T) -> Self {
        match serde_json::value::to_raw_value(value) {
            Ok(value) => Self {
                jsonrpc: JSONRPC_VERSION,
                id,
                result: Some(Payload::Json(value)),
                error: None,
            },
            Err(error) => Self::error(id, ErrorObject::internal(error.to_string())),
        }
    }

    pub fn error(id: Value, error: ErrorObject) -> Self {
        Self {
            jsonrpc: JSONRPC_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ErrorObject {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl ErrorObject {
    pub fn parse_error() -> Self {
        Self::new(PARSE_ERROR, "Parse error")
    }

    pub fn invalid_request() -> Self {
        Self::new(INVALID_REQUEST, "Invalid request")
    }

    /// `invalid_request` with a reason the client can act on.
    pub fn invalid_request_with(message: impl Into<String>) -> Self {
        Self::new(INVALID_REQUEST, message)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(METHOD_NOT_FOUND, format!("Method not found: {method}"))
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(INTERNAL_ERROR, message)
    }

    /// An error with a machine-readable `data` member.
    pub fn with_data(code: i32, message: impl Into<String>, data: Value) -> Self {
        Self {
            data: Some(data),
            ..Self::new(code, message)
        }
    }

    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
}

#[cfg(test)]
#[path = "jsonrpc_tests.rs"]
mod tests;
