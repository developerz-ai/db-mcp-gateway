//! The shapes a credential travels in. Every pattern keeps what names the
//! secret (key, scheme, URL scheme) in its groups and leaves the secret out.
//!
//! A pattern that must choose errs towards redacting: a lost word in an error
//! report costs a look at the logs, a leaked one costs a rotation. So nothing
//! is let through because it could also be harmless: `user:x@example.com` may
//! be a mail address or a login, and the text does not say which.

/// Bare service bearer tokens (spec 14). Matched on their prefix alone so a
/// truncated token is redacted too.
pub(super) const SERVICE_TOKEN: &str = r"dbmcp_svc_[0-9A-Za-z]+";

/// Compact JWS/JWT: base64url `{"…` header, payload, optional signature.
pub(super) const JWT: &str = r"eyJ[\w-]{4,}\.[\w-]{4,}\.[\w-]*";

/// A PEM private key, to its END line or, cut short, to the end of the text.
pub(super) const PEM_KEY: &str =
    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)";

/// `Bearer <credential>` with or without an `Authorization:` key before it.
pub(super) const BEARER: &str = r"(?i)\b(bearer(?:\s+|%20))[\w.~+/=%-]+";

/// `Basic <base64>` with no `Authorization:` key before it. "basic
/// authentication" has the same shape, so [`super::Scrubber`] decodes group 2
/// and redacts only a `user:password`.
pub(super) const BASIC: &str = r"(?i)\b(basic(?:\s+|%20))([\w+/-]{4,}={0,2})";

/// `scheme://userinfo@`: keeps the scheme, drops the userinfo. Two shapes:
/// `user:password@` / `:password@`, where an unencoded password may hold `/`,
/// `?`, `#` or `@` (the **last** `@` before whitespace delimits the host), and
/// a username-only `token@`. JSON may escape the slashes (`:\/\/`).
pub(super) const URL_CREDS: &str = r"(\w[\w.+-]*:(?:\\*/){2})(?:[^\s/?#@:]*:\S*|[^\s/?#@:]+)@";

/// The same URL percent-encoded, once or more, as in a query parameter.
pub(super) const ENCODED_URL_CREDS: &str =
    r#"(?i)(\w[\w.+-]*%(?:25)*3a%(?:25)*2f%(?:25)*2f)[^\s&"]*%(?:25)*40"#;

/// `user:password@host` with no scheme, as MySQL drivers and proxies write it,
/// up to the last `@`: the password may hold one. Not the `//` of a URL, `\/\/`
/// in JSON.
pub(super) const BARE_CREDS: &str =
    r"(\b[\w.-]+:)(?:[^\s/\\]|/[^\s/]|\\(?:[^\s/]|/[^\s\\]|/\\[^\s/]))\S*@";

/// A string inside a string whose quote takes `$quote` backslashes, a quote or
/// a backslash of its own `$inner` before their last character, and any other
/// escape `1` to `$other`; an unclosed one to the end of the text.
macro_rules! escaped_at {
    ($quote:literal, $inner:literal, $other:literal) => {
        concat!(
            r"\\{",
            $quote,
            r#"}"(?:[^"\\]|\\{"#,
            $inner,
            r#"}["\\]|\\{1,"#,
            $other,
            r#"}[^"\\])*(?:\\{"#,
            $quote,
            r#"}"|\z)"#,
        )
    };
}

/// JSON inside a JSON string (`\"…\"`), and that inside another. Escaped any
/// deeper, or not as JSON does it (`\'…\'`), a string goes on to the end of the
/// text: where it closes is anybody's guess.
macro_rules! escaped {
    () => {
        concat!(
            escaped_at!(1, 3, 2),
            "|",
            escaped_at!(3, 7, 6),
            r#"|\\+["'](?s:.*)"#,
        )
    };
}

/// A string literal of either SQL dialect, an unclosed one to the end of the
/// text: `'x'` with an optional prefix (`E'…'`), `"x"`, and `$tag$x$tag$` to
/// the last such mark, since another may stand inside. Whether `\'` ends one
/// depends on the dialect, so what follows it without a space goes with it.
macro_rules! sql_literal {
    () => {
        concat!(
            r"(?:(?:u&|[a-z])?'(?:[^'\\]|\\(?s:.)|'')*(?:'|\z)",
            r#"|"(?:[^"\\]|\\(?s:.)|"")*(?:"|\z)|"#,
            escaped!(),
            r"|\$\w*\$(?:(?s:.*)\$\w*\$|(?s:.*)))\S*",
        )
    };
}

/// `PASSWORD 'x'`, `PASSWORD('x')`, `SET PASSWORD FOR u = 'x'`,
/// `IDENTIFIED … BY 'x' [REPLACE 'old']`, `… AS 'hash'` and MariaDB's
/// `… VIA plugin USING 'x' [OR plugin USING 'y']`: DDL that names its secret
/// with no `password=` before it. Literals that follow each other are one
/// value, which Postgres lets go on over several lines.
pub(super) const SQL_PASSWORD: &str = concat!(
    r"(?i)\b(password(?:\s+for\b[^=;]*=\s*|\s*\(\s*|\s+)",
    r#"|identified\b[^';"$]*\b(?:by|as|using)\s+)"#,
    sql_literal!(),
    r#"(?:\s+(?:(?:replace|or\b[^';"$]*\busing)\s+)?"#,
    sql_literal!(),
    ")*",
);

/// What separates a key from its value: `=`, `:`, either percent-encoded, and
/// the assignments of other languages (`:=`, `=>`, `==`).
macro_rules! separator {
    () => {
        r"\s*(?::=|=>|={2,3}|[:=]|%(?:25)*3[ad])\s*"
    };
}

/// A quoted value, spaces included: [`escaped!`], then double and single quotes
/// (SQL's doubled `''` too), an unclosed one to the end of the text. A literal
/// may carry a prefix (`N'…'`, `E'…'`, `b"…"`), and Rust's `Debug` wraps one:
/// `Some("…")`.
macro_rules! quoted {
    () => {
        concat!(
            r"(?:[0-9a-z_.:]+\(\s*)*(?:",
            escaped!(),
            r#"|[benqrux]?"(?:[^"\\]|\\(?s:.))*(?:"|\z)"#,
            r"|(?:u&|[benqrux])?'(?:[^'\\]|\\(?s:.)|'')*(?:'|\z))",
        )
    };
}

/// `$open … $close` around more of the same, one level a `+`: what is nested
/// deeper is cut like text.
macro_rules! nested {
    ($open:literal, $inner:literal, $close:literal,) => {
        concat!($open, $inner, "*", $close)
    };
    ($open:literal, $inner:literal, $close:literal, + $($deeper:tt)*) => {
        concat!(
            $open, "(?:", $inner, "|",
            nested!($open, $inner, $close, $($deeper)*),
            ")*", $close,
        )
    };
}

/// A list or an object, balanced, else to the first closing bracket, and a
/// YAML block scalar with its empty lines.
macro_rules! enclosed {
    () => {
        concat!(
            nested!(r"\[", r"[^\[\]]", r"\]", + + + +),
            "|",
            nested!(r"\{", r"[^{}]", r"\}", + + + +),
            r"|\[[^\]]*(?:\]|\z)|\{[^}]*(?:\}|\z)",
            r"|[|>][-+0-9]*[ \t]*(?:#[^\r\n]*)?(?:(?:\r?\n)+[ \t]+[^\r\n]*)+",
        )
    };
}

/// The rest of `key<separator>value`, whose unquoted value matches `$run`; the
/// separator is group 2 or 3. A password may itself start with a quote or a
/// bracket (`password={a}b`), so a value goes on to the next space whatever
/// closed before it. Only after a quoted key (JSON) does a closing quote end
/// it, when what follows is JSON's too: there the neighbours are kept.
macro_rules! value {
    ($run:expr) => {
        concat!(
            r#"(?:(\\*["']"#,
            separator!(),
            ")(?:(?:",
            enclosed!(),
            r")\S*|(?:",
            quoted!(),
            r")(?:[^\s,;&)\]}>]\S*)?|",
            $run,
            ")|(",
            separator!(),
            ")(?:(?:",
            enclosed!(),
            "|",
            quoted!(),
            r")\S*|",
            $run,
            "))",
        )
    };
}

/// `key=value`, `key: value`, `"key": "value"` for credential-bearing keys, a
/// qualifier after the keyword (`secret_access_key`, `passwordText`), a number,
/// a plural and an index (`password[0]`) included.
pub(super) const SECRET: &str = concat!(
    r"(?i)((?:password|passwd|pwd|(?:\b|_)pass(?:phrase)?|secret|token|dsn|credential",
    r"|(?:api|private|signing|encryption|account|access|shared)[_-]?key)",
    r"(?:[_-]?(?:access|key|hash|value|base|id|text|plain|new|old|current|confirm(?:ation)?|[0-9]+))*",
    r"s?(?:\[[^\]\s]*\])*)",
    value!(r"(?:(?:basic|bearer|digest|negotiate)\s+)?\S+"),
);

/// A header's `name=value`, the value quoted or not, with the spaces HTTP
/// allows around the `=`.
macro_rules! parameter {
    () => {
        concat!(r"[\w.*-]+[ \t]*=[ \t]*(?:", quoted!(), r"|[^\s,]+)")
    };
}

/// An `Authorization` header: `<scheme> <credential>` whatever the scheme, or
/// all of its parameters, any of which may be the credential (`Digest`, AWS's
/// `Signature=`). A known scheme may have its credential on the next line.
pub(super) const AUTHORIZATION: &str = concat!(
    "(?i)(authorizations?)",
    value!(concat!(
        r"(?:(?:basic|bearer|digest|negotiate)\s+|[\w-]+[ \t]+)?(?:",
        parameter!(),
        r"(?:\s*,[\s,]*",
        parameter!(),
        r")*\S*|\S+)",
    )),
);

/// `--password x` on a command line, and the same as a list of arguments. With
/// `=` it is a [`SECRET`].
pub(super) const FLAG: &str = concat!(
    r#"(?i)((?:^|[\s"'`(\[=])--?(?:[0-9a-z_-]*-)?(?:password|passwd|pwd|pass(?:phrase)?|secret|token|api-?key)"#,
    r#"(?:\s+|\\*["']\s*,\s*))(?:(?:"#,
    quoted!(),
    r")\S*|[^\s-]\S*|-[^\s-]\S*)",
);

/// Redis' `AUTH [user] password`, typed or as a list of arguments. Upper case
/// only: the word is common in lower.
pub(super) const REDIS_AUTH: &str = concat!(
    r"\b(?:(AUTH[ \t]+)(?:(?:",
    quoted!(),
    r")\S*|\S+)(?:[ \t]+(?:(?:",
    quoted!(),
    r")\S*|\S+))?",
    r#"|(AUTH\\*["']\s*,\s*)(?:"#,
    quoted!(),
    r")(?:\s*,\s*(?:",
    quoted!(),
    "))?)",
);

/// A `Cookie` / `Set-Cookie` header: every `name=value` pair of it.
pub(super) const COOKIE: &str = concat!("(?i)(cookies?)", value!(r"(?:\S*;[ \t]+)*\S+"));

/// Env names whose **values** must never reach GlitchTip and that no other
/// pattern covers: a userinfo-less `STATE_DB_URL=…` leaks the internal
/// hostname. Leading `\b` is zero-width, so `MY_STATE_DB_URL` (`_`→`S` is not
/// a word boundary) is left alone.
pub(super) const SENSITIVE_KEY: &str = concat!(
    r"(?i)\b(STATE_DB_URL|TARGET_DB_URL|PERMISSIONS_DB_DSN|OIDC_CLIENT_SECRET|SESSION_SIGNING_KEY)",
    value!(r"\S+"),
);

/// JSON object keys whose whole value is redacted regardless of its shape.
/// Compared against the key lowercased with every non-alphanumeric dropped, so
/// `api_key`, `Api-Key` and `apikey` are one entry; substring match, so
/// `access_token`, `x-api-key` and `set-cookie` are covered.
pub(super) const SENSITIVE_JSON_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "dsn",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "privatekey",
    "signingkey",
    "encryptionkey",
    "accountkey",
    "accesskey",
    "statedburl",
    "targetdburl",
];
