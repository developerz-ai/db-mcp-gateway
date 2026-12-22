//! The gateway's one credential masker: compiled patterns and the string and
//! JSON passes over them. GlitchTip events go through it (`sentry_scrub`, in
//! the binary). Built once per process by [`shared`]; the boot calls it first
//! and refuses to start when it cannot be built.

mod patterns;
#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use regex::{Captures, Regex};
use serde_json::{Map, Value};

use patterns::SENSITIVE_JSON_KEYS;

/// Sentinel substituted for every detected secret.
pub const REDACTED: &str = "***REDACTED***";

/// The scrubber could not be built. One failure mode only: a pattern that does
/// not compile under this build's `regex` features. Names the constant so the
/// operator does not have to diff the regexes against a feature list.
#[derive(Debug, Clone, thiserror::Error)]
#[error(
    "credential-scrubbing pattern `{name}` failed to compile; this build's `regex` features do not cover it — see the `regex` dependency in Cargo.toml and `bin/check-scrub-features`"
)]
pub struct ScrubberError {
    name: &'static str,
    #[source]
    source: regex::Error,
}

/// The compiled patterns, owned by the `before_send` hook for the life of the
/// process. Construction is the only place compilation can fail, so every
/// method below is total — there is no "scrubber that might not work" state to
/// branch on at send time.
#[derive(Debug)]
pub struct Scrubber {
    basic: Regex,
    /// Applied in order; each replaces only the secret portion of its match.
    passes: Vec<(Regex, String)>,
}

impl Scrubber {
    /// Compile every pattern. The literals are static, so the only way this
    /// fails is a build whose `regex` features do not cover what they use
    /// (`unicode-case` for `(?i)`, `unicode-perl` for `\w`/`\s`/`\b`) — a
    /// dependency defect, surfaced at boot, which calls [`shared`] first.
    pub fn new() -> Result<Self, ScrubberError> {
        let whole = REDACTED;
        // Of the groups before the secret only those that matched are there.
        let after_key = &format!("${{1}}${{2}}${{3}}{REDACTED}");
        let userinfo = &format!("${{1}}{REDACTED}@");
        let env = &format!("${{1}}={REDACTED}");
        // Self-identifying tokens go first so they are caught wherever they
        // sit; then URL userinfo, so `dsn: postgres://u:p@h` loses `u:p` even
        // though `dsn:` also matches a later pass; then the env-name
        // allowlist (whole value); then secrets named by a keyword.
        let passes = [
            ("PEM_KEY", patterns::PEM_KEY, whole),
            ("SERVICE_TOKEN", patterns::SERVICE_TOKEN, whole),
            ("JWT", patterns::JWT, whole),
            ("BEARER", patterns::BEARER, after_key),
            ("URL_CREDS", patterns::URL_CREDS, userinfo),
            ("ENCODED_URL_CREDS", patterns::ENCODED_URL_CREDS, userinfo),
            ("SQL_PASSWORD", patterns::SQL_PASSWORD, after_key),
            ("SENSITIVE_KEY", patterns::SENSITIVE_KEY, env),
            ("AUTHORIZATION", patterns::AUTHORIZATION, after_key),
            ("COOKIE", patterns::COOKIE, after_key),
            ("SECRET", patterns::SECRET, after_key),
            ("FLAG", patterns::FLAG, after_key),
            ("REDIS_AUTH", patterns::REDIS_AUTH, after_key),
            ("BARE_CREDS", patterns::BARE_CREDS, userinfo),
        ];
        let compiled = passes
            .into_iter()
            .map(|(name, pattern, replacement)| {
                Ok((compile(name, pattern)?, replacement.to_owned()))
            })
            .collect::<Result<_, ScrubberError>>()?;
        Ok(Self {
            basic: compile("BASIC", patterns::BASIC)?,
            passes: compiled,
        })
    }

    /// Redact credentials in `s`. Text that matches nothing comes back
    /// byte-identical.
    pub fn scrub_str(&self, s: &str) -> String {
        let basic = self.basic.replace_all(s, |found: &Captures<'_>| {
            if is_basic_credential(&found[2]) {
                format!("{}{REDACTED}", &found[1])
            } else {
                found[0].to_owned()
            }
        });
        self.passes
            .iter()
            .fold(basic.into_owned(), |text, (pattern, replacement)| {
                pattern
                    .replace_all(&text, replacement.as_str())
                    .into_owned()
            })
    }

    /// Redact a JSON tree: the whole value under a sensitive key, every other
    /// string leaf (and object key) by pattern.
    pub fn scrub_json(&self, value: &mut Value) {
        match value {
            Value::String(s) => *s = self.scrub_str(s),
            Value::Array(items) => items.iter_mut().for_each(|v| self.scrub_json(v)),
            Value::Object(map) => {
                let scrubbed: Map<String, Value> = std::mem::take(map)
                    .into_iter()
                    .map(|(key, mut v)| {
                        if is_sensitive_key(&key) {
                            redact_all(&mut v);
                        } else {
                            self.scrub_json(&mut v);
                        }
                        (self.scrub_str(&key), v)
                    })
                    .collect();
                *map = scrubbed;
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => {}
        }
    }
}

/// Whether a JSON object key names a credential (see [`SENSITIVE_JSON_KEYS`]).
fn is_sensitive_key(key: &str) -> bool {
    let normalized: String = key
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    normalized == "pass"
        || SENSITIVE_JSON_KEYS
            .iter()
            .any(|needle| normalized.contains(needle))
}

/// Whether `encoded` is the `user:password` of HTTP Basic auth, and not the
/// second word of "basic authentication": in either base64 alphabet, padded or
/// not, and also when a log line cut it short.
fn is_basic_credential(encoded: &str) -> bool {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let mut standard = encoded
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    // One leftover digit encodes no byte: the rest still decodes without it.
    if standard.len() % 4 == 1 {
        standard.pop();
    }
    LENIENT
        .decode(standard)
        .is_ok_and(|credential| credential.contains(&b':'))
}

/// Replace every string and number beneath `value` with the sentinel. The
/// shape (objects, arrays, null, bool) survives so typed protocol fields still
/// deserialise.
fn redact_all(value: &mut Value) {
    match value {
        Value::String(_) | Value::Number(_) => *value = Value::String(REDACTED.to_owned()),
        Value::Array(items) => items.iter_mut().for_each(redact_all),
        Value::Object(map) => map.values_mut().for_each(redact_all),
        Value::Null | Value::Bool(_) => {}
    }
}

static SHARED: LazyLock<Result<Scrubber, ScrubberError>> = LazyLock::new(Scrubber::new);

/// The process's scrubber, compiled on first use. `Err` only in a build whose
/// `regex` features are short, which the boot turns into a refusal to start;
/// a caller that is handed one shows nothing rather than unmasked text.
pub fn shared() -> Result<&'static Scrubber, &'static ScrubberError> {
    SHARED.as_ref()
}

/// Compile one named pattern, tagging a failure with the constant's name.
fn compile(name: &'static str, pattern: &str) -> Result<Regex, ScrubberError> {
    Regex::new(pattern).map_err(|source| ScrubberError { name, source })
}
