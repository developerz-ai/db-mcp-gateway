//! The gateway's one credential masker: compiled patterns and the string and
//! JSON passes over them. GlitchTip events go through it (`sentry_scrub`, in
//! the binary). Built once per process by [`shared`]; the boot calls it first
//! and refuses to start when it cannot be built.

mod folded;
mod names;
mod patterns;
#[cfg(test)]
mod tests;

use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value, json};

use folded::Folded;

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
    /// For a [`Folded`] text, whose characters `kind` tells apart.
    marker: Regex,
    kind: Regex,
    /// Each with the secret between its first group and its group `end`.
    logins: [Regex; 4],
    token: Regex,
}

impl Scrubber {
    /// Compile every pattern. The literals are static, so the only way this
    /// fails is a build whose `regex` features do not cover what they use
    /// (`unicode-case` for `(?i)`, `unicode-perl` for `\w`/`\s`/`\b`) — a
    /// dependency defect, surfaced at boot, which calls [`shared`] first.
    pub fn new() -> Result<Self, ScrubberError> {
        Ok(Self {
            marker: compile("marker", &folded::expression(&patterns::marker()))?,
            kind: compile("KIND", folded::KIND)?,
            logins: [
                compile("URL", patterns::URL)?,
                compile("CUT_URL", patterns::CUT_URL)?,
                compile("LOGIN", patterns::LOGIN)?,
                compile("MYSQL_LOGIN", patterns::MYSQL_LOGIN)?,
            ],
            token: compile("TOKEN", patterns::TOKEN)?,
        })
    }

    /// Redact credentials in `s`: all of it behind the first marker of one, and
    /// logins and tokens before that. Text without any comes back
    /// byte-identical.
    pub fn scrub_str(&self, s: &str) -> String {
        let logins = self.logins.iter().flat_map(|login| login.captures_iter(s));
        let logins =
            logins.filter_map(|found| Some(found.get(1)?.end()..found.name("end")?.start()));
        // One sign right behind the name stays; a second one is the value.
        let marked = self.first_marker(s).map(|marker| {
            let sign = s[marker.start..].starts_with(['=', ':']);
            marker.start + usize::from(sign)..s.len()
        });
        let marked = marked.filter(|value| !s[value.clone()].trim().is_empty());
        let tokens = self.token.find_iter(s).map(|token| token.range());
        mask(s, logins.chain(marked).chain(tokens).collect())
    }

    /// Redact a JSON tree: the whole value under a sensitive key, every other
    /// string (and object key) as text. A list is one text, not many: behind
    /// `"--password"` or `"AUTH"` all of it goes. So does the `value` of an
    /// object that names it (`{"name": "DB_PASSWORD", "value": …}`).
    pub fn scrub_json(&self, value: &mut Value) {
        match value {
            Value::String(s) => *s = self.scrub_str(s),
            Value::Array(items) => {
                let mut marked = false;
                for item in items {
                    if marked {
                        redact(item);
                        continue;
                    }
                    marked = self.marks_the_next(item);
                    self.scrub_json(item);
                }
            }
            Value::Object(map) => {
                let is_value = |key: &str| key.eq_ignore_ascii_case("value");
                // Whatever the label's own field is called; the `type` of an
                // exception is none.
                let is_label = |key: &str| !is_value(key) && !key.eq_ignore_ascii_case("type");
                let named = map.keys().any(|key| is_value(key))
                    && map.iter().any(|(key, name)| {
                        is_label(key)
                            && name
                                .as_str()
                                .is_some_and(|name| self.is_sensitive_key(name))
                    });
                let scrubbed: Map<String, Value> = std::mem::take(map)
                    .into_iter()
                    .map(|(key, mut v)| {
                        if self.is_sensitive_key(&key) || (named && is_value(&key)) {
                            redact(&mut v);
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

    /// The first marker in `text`, from behind the name in it.
    fn first_marker(&self, text: &str) -> Option<Range<usize>> {
        self.marker_up_to(text, 0)
    }

    /// The first marker in `text` that does not end before `least`.
    fn marker_up_to(&self, text: &str, least: usize) -> Option<Range<usize>> {
        let text = Folded::new(&self.kind, text);
        let mut at = 0;
        while let Some(found) = self.marker.captures_at(text.text(), at) {
            let end = found.get(0)?.end();
            if let Some(name) = found.iter().skip(1).flatten().next()
                && text.place(end) >= least
            {
                return Some(text.place(name.end())..text.place(end));
            }
            at = end;
        }
        None
    }

    /// Whether a JSON object key names a credential: it holds one of the names,
    /// or an assignment to it is a marker.
    fn is_sensitive_key(&self, key: &str) -> bool {
        names::are_in(key) || self.first_marker(&format!("{key}=x")).is_some()
    }

    /// Whether `item` makes a credential of what follows it in a list. It is
    /// judged as the same list in a text would be: the marker has to reach the
    /// end of the item.
    fn marks_the_next(&self, item: &Value) -> bool {
        let Value::String(_) = item else {
            return false;
        };
        let itself = item.to_string().len();
        self.marker_up_to(&json!([item, "X1"]).to_string(), itself)
            .is_some()
    }
}

/// `text` with one sentinel for each stretch of it that `secrets` cover.
fn mask(text: &str, mut secrets: Vec<Range<usize>>) -> String {
    secrets.retain(|secret| !secret.is_empty());
    secrets.sort_unstable_by_key(|secret| secret.start);
    let mut masked = String::with_capacity(text.len());
    let mut done = 0;
    for secret in secrets {
        if secret.start > done || masked.is_empty() {
            masked.push_str(&text[done..secret.start]);
            masked.push_str(REDACTED);
        }
        done = done.max(secret.end);
    }
    masked.push_str(&text[done..]);
    masked
}

/// Replace `value` whole, its keys included: they may be the secret too.
fn redact(value: &mut Value) {
    if !matches!(value, Value::Null | Value::Bool(_)) {
        *value = Value::String(REDACTED.to_owned());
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
