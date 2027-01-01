//! The private evidence stored with a completed tabular response.

use std::fmt;
use std::io;

use hmac::{Hmac, KeyInit, Mac};
use serde_json::Value;
use sha2::Sha256;
use uuid::Uuid;

const DOMAIN: &[u8] = b"dbmcp:audit-result:rows:v2\0";
const VERSION: u8 = 2;

pub(crate) struct Evidence {
    key_id: String,
    bytes: [u8; 33],
}

impl fmt::Debug for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Evidence([redacted])")
    }
}

impl Evidence {
    pub(crate) fn columns(&self) -> (&str, &[u8]) {
        (&self.key_id, &self.bytes)
    }
}

type RowsMac = Hmac<Sha256>;

fn start(request_id: &Uuid, key: &[u8; 32]) -> Result<RowsMac, FormatError> {
    let mut mac = <RowsMac as KeyInit>::new_from_slice(key).map_err(|_| FormatError)?;
    mac.update(DOMAIN);
    mac.update(request_id.as_bytes());
    Ok(mac)
}

struct MacWriter(RowsMac);

impl io::Write for MacWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(crate) fn sign(
    request_id: &Uuid,
    key_id: &str,
    key: &[u8; 32],
    rows: &[Vec<Value>],
) -> Result<Evidence, FormatError> {
    let mut writer = MacWriter(start(request_id, key)?);
    serde_json::to_writer(&mut writer, rows).map_err(|_| FormatError)?;
    let mut bytes = [VERSION; 33];
    bytes[1..].copy_from_slice(&writer.0.finalize().into_bytes());
    Ok(Evidence {
        key_id: key_id.to_owned(),
        bytes,
    })
}

#[derive(Debug, thiserror::Error)]
#[error("invalid or unsupported audit result evidence")]
pub(crate) struct FormatError;

pub(crate) fn validate_format(bytes: &[u8]) -> Result<&[u8], FormatError> {
    match bytes.split_first() {
        Some((&VERSION, mac)) if mac.len() == 32 => Ok(mac),
        _ => Err(FormatError),
    }
}

/// `rows` has already been validated as JSON. Keep the original bytes of
/// every string and token, skipping only lexical JSON whitespace.
pub(crate) fn verify(
    request_id: &Uuid,
    key: &[u8; 32],
    tag: &[u8],
    rows: &serde_json::value::RawValue,
) -> bool {
    let Ok(mut mac) = start(request_id, key) else {
        return false;
    };
    let bytes = rows.get().as_bytes();
    let (mut quoted, mut escaped, mut start) = (false, false, 0);
    for (i, &byte) in bytes.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            if i > start {
                mac.update(&bytes[start..i]);
            }
            start = i + 1;
        }
    }
    mac.update(&bytes[start..]);
    mac.verify_slice(tag).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, value::RawValue};

    #[test]
    fn version_two_binds_the_request_and_empty_rows() {
        let key = [7; 32];
        let mut reference = <RowsMac as KeyInit>::new_from_slice(&key).unwrap();
        reference.update(b"dbmcp:audit-result:rows:v2\0");
        reference.update(uuid::Uuid::nil().as_bytes());
        reference.update(b"[]");
        let evidence = sign(&Uuid::nil(), "test", &key, &[]).unwrap();
        let (_, bytes) = evidence.columns();
        assert_eq!(bytes[0], 2);
        assert_eq!(&bytes[1..], reference.finalize().into_bytes().as_slice());
        assert!(validate_format(&bytes[1..]).is_err());
        let tag = validate_format(bytes).unwrap();
        let rows = serde_json::from_str::<&RawValue>("[]").unwrap();
        assert!(verify(&Uuid::nil(), &key, tag, rows));
        assert!(!verify(&Uuid::new_v4(), &key, tag, rows));
        let mut legacy = bytes.to_vec();
        legacy[0] = 1;
        assert!(validate_format(&legacy).is_err());
    }

    #[test]
    fn verification_preserves_json_lexemes_and_order() {
        let key = [7; 32];
        let evidence = sign(
            &Uuid::nil(),
            "test",
            &key,
            &[vec![json!({"b": null, "a": 1.0}), json!("a b")]],
        )
        .unwrap();
        let tag = validate_format(evidence.columns().1).unwrap();
        for (raw, expected) in [
            (r#"[ [{"b":null, "a":1.0},"a b"] ]"#, true),
            (r#"[[{"b":null,"a":1},"a b"]]"#, false),
            (r#"[[{"b":null,"a":1.00},"a b"]]"#, false),
            (r#"[[{"a":1.0,"b":null},"a b"]]"#, false),
            (r#"[[{"b":null,"a":1.0},"a\u0020b"]]"#, false),
        ] {
            assert_eq!(
                verify(
                    &Uuid::nil(),
                    &key,
                    tag,
                    serde_json::from_str::<&RawValue>(raw).unwrap()
                ),
                expected
            );
        }
    }
}
