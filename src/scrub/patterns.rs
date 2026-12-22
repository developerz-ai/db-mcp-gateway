//! Where a credential begins. Where it ends is not asked: quotes, brackets,
//! comments and line breaks end a value in one language and belong to it in the
//! next, and a masker that believes the wrong one leaks the rest. So the first
//! marker of a credential gives up all of the text behind it.
//!
//! What stands before a marker stays, and so does prose that only names a
//! credential: `password authentication failed`, `token expired`.

use super::names;

/// An ASCII character by its number, up to its two hex digits: `%3D`, `\u003d`,
/// `\x3d`. A URL may be escaped twice.
const CODE: &str = r"(?:%(?:25)*|\\+(?:u00|x))";

/// Where a comment begins that stands between a keyword and its literal.
const COMMENT: &str = r"(?:--|#|/\*)";

/// What follows a closing quote or bracket. A value opens with something else,
/// or with some of these and then something else, all without a space.
const CLOSED: &str = r#",;:.(<)\]}>"'=\-/|\\"#;

/// The one regular expression that looks for a marker. Its groups hold the name
/// in it; an alternative without a group is no marker. The leftmost match
/// counts, and of several there the first alternative.
pub(super) fn marker() -> String {
    let name = names::pattern();
    let db_url = names::db_url_pattern();
    // Line breaks that a string spells out, a line that goes on behind a
    // backslash, the `+` of a form and the colours of a terminal count as space.
    let space = format!(
        r"(?:[\s\x00+]|\\+[nrt0\s]|{CODE}(?:20|0[09ad])|(?:\x1b|{CODE}1b|\\+u\{{1b\}})\[[\d;]*m)"
    );
    let quote = format!(r#"(?:\\*["']|{CODE}2[27]|&(?:quot|apos|#3[49]);)"#);
    // Of `:=` and `==` the second half counts as value.
    let sign = format!(r"(?:[-=]>|<-|[=:]|{CODE}3[ad]|&#(?:58|61);)");
    // Where a word begins, also behind an escaped character: `\nAUTH`.
    let start = format!(r"(?:\b|\\[nrt]|{CODE}[0-9a-f]{{2}})");
    let quoted = format!(r"(?:{quote}|[`\]])*");
    // What may stand between a name and its sign: `cfg["password"] =`,
    // `password[0]:`, `password +=`.
    let around = format!(r"(?:{space}|{quote}|[`\])}}!<>~+?*]|\[\d*|{CODE}5[bd]\d*)*");
    // A string or number of SQL, or a comment before it.
    let literal = format!(r"(?:(?:[enbxr]|u&|_\w+)?{quote}|`|\$|0x|{COMMENT})");
    let where_or_how = concat!(
        r"[\w.-]*?(?:[_-](?:file|path|endpoint|method|type)",
        "|(?-i:File|Path|Endpoint|Method|Type))",
    );

    let alternatives = [
        // No markers: a key of the config, as the gateway quotes one.
        r"`tokens?:`(?: or |,| \(|\)| must )".to_owned(),
        // `token_file: /run/token`, `--token-file /run/token`
        format!(r"[\w.-]*{name}{where_or_how}(?:{quoted}\s*{sign}|\s)"),
        // Why a reference to a secret does not resolve (`config::SecretError`).
        concat!(
            r"(?:\w*password \((?:read|write) tier\)|tokens\[\d+\]): ",
            "(?:env var |secret (?:file|backend) |malformed secret reference)",
        )
        .into(),
        r"bearer (?:check failed|refused)\b".into(),
        r"\b(?-i:AUTH) (?:failed(?:[.:,;)]|\s+(?:for|with|on|to)\b|\s*\z)|<password> called\b)"
            .into(),
        // "basic authentication": of a length that padded base64 never has.
        r"basic\s+(?-i:auth|[A-Za-z](?:[a-z]{4})*[a-z]{0,2})(?:[^\w+/=%:\\-]|\z)".into(),
        names::NO_PASS.into(),
        // A stack frame of the gateway, up to its last part, which may be the
        // target of a log line: `db_mcp_gateway::auth::token: …`.
        r"\bdb_mcp_gateway::(?:\w+::)*".into(),
        // Markers: `password=`, `"password": `, `password%3D`, `password (new):`
        format!(r"(\w*{name}){around}{sign}"),
        format!(r"(\w*{name}){space}*\([^()]*\){space}*{sign}"),
        // `Token("x")`, `Token { raw: "x" }`, `tokens["x"]`; not `token(s)`
        format!(r"(\w*{name})(?:{space}*\{{|\((?:[^)s]|s[^)])|\[(?:[^\]\d]|\d+[^\]\d]))"),
        // `("password", "x")`, `["password" "x"]`
        format!(r"(\w*{name}){quote}(?:{space}|,)+(?:{quote}|[(\[{{])"),
        // `name: DB_PASSWORD`, then `value: x`
        format!(r"(\w*{name}){quoted}(?:{space}|[,;])+{quoted}value{quoted}{space}*{sign}"),
        // `<password>x`, `<password type="y">x`; not `<password> called`
        format!(
            r"((?:<|{CODE}3c|&lt;)[\w:.-]*{name})(?:{space}[^<>]*)?(?:>|{CODE}3e|&gt;)(?:[{CLOSED}]*[^\s{CLOSED}]|[^<]*<)"
        ),
        // `PASSWORD'x'`; not `the "password" field`, nor `the password's`
        format!(r#"(\w*{name})\\*"[{CLOSED}]*[^\s{CLOSED}]"#),
        format!(r"(\w*{name})\\*'(?:[{CLOSED}]+[^\s{CLOSED}]|[^\ss{CLOSED}]|s[^\s{CLOSED}])"),
        // `--password x`, also in a list of arguments
        format!(r"((?:--|(?:\B|\\[nrt])-)[\w.-]*{name}){quoted}(?:{space}|,)+"),
        // `PASSWORD 'x'`, `PASSWORD ('x')`, `PASSWORD /* … */ 'x'`
        format!(r"(\w*{name}){space}+\(?{space}*{literal}"),
        format!(r"(\w*password\w*)(?:\({space}*{literal}|{COMMENT})"),
        // `PASSWORD FOR 'u'@'h' = 'x'`; not `password for user "app"`
        format!(r"(password{space}+for\b)[^=]*?(?:=|{CODE}3d)"),
        // `IDENTIFIED WITH p BY 'x'`; not `identified by its host`
        format!(r"(identified)(?:{space}+`?\w+`?){{0,6}}{space}*{literal}"),
        // Redis' command; in lower case, where the word is common, only as an
        // argument, `"auth", "x"`, or a call, `auth("x")`
        format!(r"({start}(?-i:AUTH)){quoted}(?:{space}|[,:=])+"),
        format!(r"(auth)(?:{quote}(?:{space}|,)+|\({space}*){quote}"),
        format!(r"(bearer|basic){quoted}(?:{space}|[,:=])+"),
        format!(r"(authorization|cookie){space}+[^\s=]+="),
        r"(-----BEGIN[\w %+]*PRIVATE[\d %+]*KEY[\w %+]*-----)".into(),
        // Not `MY_STATE_DB_URL`, which is somebody else's
        format!(r"({start}{db_url}){around}{sign}"),
    ];
    format!("(?i){}", alternatives.join("|"))
}

/// The userinfo of a URL, whatever a password in it holds: from the first `://`
/// to the last `@` of the text. JSON may escape the slashes, a query the URL.
pub(super) const URL: &str = concat!(
    r"(?is)((?::|%(?:25)*3a)(?:\\*/|%(?:25)*2f|\\+u002f){2})",
    r".*(?<end>@|%(?:25)*40|\\+u0040)",
);

/// A URL cut short in its password: no `@` follows, and no port has letters.
pub(super) const CUT_URL: &str = r#"(://[^\s/@:\["']*:)\d*[^\d\s/?#@"'),;:.\]}>\\][^@]*(?<end>\z)"#;

/// `user:password@host` with no scheme, as proxies write it, up to the last `@`
/// before a space. A mail address behind a label reads the same.
pub(super) const LOGIN: &str = r"(\b[\w.-]+:|(?:\A|[\s(=]):)(?:[^\s/]|/[^\s/])\S*(?<end>@)";

/// The same as MySQL drivers write it, where the network behind the `@` shows
/// how far a password with spaces goes.
pub(super) const MYSQL_LOGIN: &str =
    r"(?s)(\b[\w.-]+:|(?:\A|[\s(=]):)(?:[^\s/]|/[^\s/]).*(?<end>@)\w*\(";

/// What shows by itself that it is a credential, and where it ends: a service
/// token (spec 14), on its prefix alone so that a truncated one goes too, and a
/// JWT or JWE, `{"…` in base64url and the parts behind it.
pub(super) const TOKEN: &str = r"dbmcp_svc_[0-9A-Za-z]+|eyJ[\w-]{4,}\.[\w-]*(?:\.[\w-]*)+";
