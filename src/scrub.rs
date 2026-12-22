//! The gateway's one credential masker: compiled patterns and the string and
//! JSON passes over them. GlitchTip events go through it (`sentry_scrub`, in
//! the binary). Built once per process by [`shared`]; the boot calls it first
//! and refuses to start when it cannot be built.

mod benign;
mod patterns;
#[cfg(test)]
mod tests;

use std::sync::LazyLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use benign::Benign;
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
    /// Applied in order; each replaces only the secret portion of its match.
    passes: Vec<Pass>,
}

#[derive(Debug)]
struct Pass {
    pattern: Regex,
    replacement: String,
    benign: Benign,
}

impl Pass {
    fn apply(&self, text: &str) -> String {
        let masked = self.pattern.replace_all(text, |found: &Captures<'_>| {
            if (self.benign)(text, found) {
                return found[0].to_owned();
            }
            let mut masked = String::new();
            found.expand(&self.replacement, &mut masked);
            masked
        });
        masked.into_owned()
    }
}

impl Scrubber {
    /// Compile every pattern. The literals are static, so the only way this
    /// fails is a build whose `regex` features do not cover what they use
    /// (`unicode-case` for `(?i)`, `unicode-perl` for `\w`/`\s`/`\b`) — a
    /// dependency defect, surfaced at boot, which calls [`shared`] first.
    pub fn new() -> Result<Self, ScrubberError> {
        let whole = REDACTED;
        let after_1 = &format!("${{1}}{REDACTED}");
        let after_key = &format!("${{1}}${{2}}${{3}}{REDACTED}");
        let userinfo = &format!("${{1}}{REDACTED}@");
        let bare = &format!("${{1}}{REDACTED}@${{3}}");
        let env = &format!("${{1}}={REDACTED}");
        // Self-identifying tokens go first so they are caught wherever they
        // sit; then URL userinfo, so `dsn: postgres://u:p@h` loses `u:p` even
        // though `dsn:` also matches a later pass; then the env-name
        // allowlist (whole value); then secrets named by a keyword.
        let passes: [(&'static str, &str, &str, Benign); 15] = [
            ("BASIC", patterns::BASIC, after_1, benign::basic_word),
            ("PEM_KEY", patterns::PEM_KEY, whole, benign::never),
            (
                "SERVICE_TOKEN",
                patterns::SERVICE_TOKEN,
                whole,
                benign::never,
            ),
            ("JWT", patterns::JWT, whole, benign::never),
            ("BEARER", patterns::BEARER, after_1, benign::never),
            (
                "URL_CREDS",
                patterns::URL_CREDS,
                userinfo,
                benign::port_and_query,
            ),
            (
                "ENCODED_URL_CREDS",
                patterns::ENCODED_URL_CREDS,
                userinfo,
                benign::never,
            ),
            (
                "SQL_PASSWORD",
                patterns::SQL_PASSWORD,
                after_1,
                benign::never,
            ),
            ("SENSITIVE_KEY", patterns::SENSITIVE_KEY, env, benign::never),
            (
                "AUTHORIZATION",
                patterns::AUTHORIZATION,
                after_key,
                benign::never,
            ),
            ("COOKIE", patterns::COOKIE, after_key, benign::never),
            ("SECRET", patterns::SECRET, after_key, benign::never),
            ("FLAG", patterns::FLAG, after_1, benign::prose),
            ("REDIS_AUTH", patterns::REDIS_AUTH, after_1, benign::prose),
            (
                "BARE_CREDS",
                patterns::BARE_CREDS,
                bare,
                benign::name_at_domain,
            ),
        ];
        let compiled = passes
            .into_iter()
            .map(|(name, pattern, replacement, benign)| {
                Ok(Pass {
                    pattern: compile(name, pattern)?,
                    replacement: replacement.to_owned(),
                    benign,
                })
            });
        Ok(Self {
            passes: compiled.collect::<Result<_, ScrubberError>>()?,
        })
    }

    /// Redact credentials in `s`. Text that matches nothing comes back
    /// byte-identical.
    pub fn scrub_str(&self, s: &str) -> String {
        self.passes
            .iter()
            .fold(s.to_owned(), |text, pass| pass.apply(&text))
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
