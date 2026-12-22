//! Attempts to get a credential past the masker.

use base64::Engine as _;
use base64::prelude::{BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use proptest::prelude::*;

use super::secret;
use crate::scrub::{REDACTED, Scrubber, shared};

/// Every form, each with the substrings that must not survive.
fn forms() -> Vec<(String, Vec<String>)> {
    let s = secret();
    let service = ["dbmcp", "svc", &"0a".repeat(32)].join("_");
    let basic = BASE64_STANDARD.encode(format!("app:{s}"));
    let basic_url = BASE64_URL_SAFE_NO_PAD.encode(format!("app:{s}??>>"));
    let pem = |body: &str| {
        format!(
            "-----BEGIN {0}-----\n{body}\n-----END {0}-----",
            "PRIVATE KEY"
        )
    };
    let one = |text: String| (text, vec![s.clone()]);
    vec![
        // URL userinfo: unencoded delimiters in the password, percent-encoded
        // passwords and percent-encoded URLs.
        one(format!("postgres://app:{s}?x@db.internal/app")),
        one(format!("postgres://app:a#{s}@db.internal/app")),
        one(format!("postgres://app:a/b@{s}@db.internal/app")),
        one(format!("postgres://app:%40{s}%2F@db.internal/app")),
        one(format!("next=postgres%3A%2F%2Fapp%3A{s}%40db.internal")),
        one(format!("next=redis%253A%252F%252F%253A{s}%2540cache")),
        one(format!("mongodb+srv://app:{s}@cluster.example.net/?w=1")),
        one(format!(r#"{{"url":"postgres:\/\/app:{s}@db\/app"}}"#)),
        one(format!("dial app:{s}@tcp(db.internal:3306)/app failed")),
        one(format!("proxy app:{s}@db.internal:6432 refused")),
        // No address behind the host shows that it is a credential, or the URL
        // is not spelled the way the URL passes read one.
        one(format!("dial app:{s}@db failed")),
        one(format!("user=app:{s}@db.internal")),
        one(format!("dial app:{s}@db.example.com failed")),
        one(format!("dial user:{s}@db.internal failed")),
        one(format!("dial user:{s}@10.0.0.5 failed")),
        one(format!("postgres:///app:{s}@db/app")),
        one(format!("postgres%3A//app:{s}@db/app")),
        one(format!("//app:{s}@db/app")),
        one(format!("postgres://app@srv:{s}@db.internal")),
        one(format!("postgres://app@user:{s}@example.com")),
        one(format!("app:{s}@db.example.com,user:alice@example.com")),
        // A login that is named like a label, at a host that could have mail.
        one(format!("dial user:{s}@db.example.com failed")),
        one(format!("level:info,user:{s}@db.example.com")),
        // A web password that starts like a port.
        one(format!("http://app:1#{s}@es:9200/x")),
        one(format!("https://app:12345?{s}@es/x")),
        one(format!("https://app:12/{s}@es/x")),
        one(format!("http://app:1#{s}==@es:9200/x")),
        one(format!("https://app:12345/?a={s}@es/x")),
        // Key-value DSNs and their quoting.
        one(format!("host=db user=app password={s} dbname=app")),
        one(format!(r"host=db password='it\'s {s}' dbname=app")),
        one(format!("host=db password='it''s {s}' dbname=app")),
        one(format!("password=\"cut short {s}")),
        one(format!("jdbc:mysql://db/app?user=app&password={s}")),
        one(format!("body=user%3Dapp%26password%3D{s}")),
        one(format!("DB_PASS={s}")),
        one(format!("passphrase: {s}")),
        one(format!("AWS_SECRET_ACCESS_KEY={s}")),
        one(format!("secretAccessKey: {s}")),
        one(format!("AccountKey={s};EndpointSuffix=x")),
        one(format!("signing_key = {s}")),
        one(format!("password_hash={s}")),
        one(format!("password1={s}")),
        one(format!("password[0]={s}")),
        one(format!("passwords[0][1]: {s}")),
        one(format!(r#"sent {{"passwordText":"{s}"}}"#)),
        // Assignments and literals of other languages.
        one(format!("password => 'a {s}'")),
        one(format!("password := 'a {s}'")),
        one(format!("password == \"a {s}\"")),
        one(format!("CREATE LOGIN app WITH PASSWORD = N'a {s}'")),
        one(format!(r#"Target {{ password: Some("a {s}"), port: 1 }}"#)),
        one(format!(r#"token: Ok(Some("a {s}"))"#)),
        one(format!("password=b'a {s}'")),
        // Command lines.
        one(format!("psql --password {s} -h db")),
        one(format!("run --db-password 'a {s}' now")),
        one(format!(r#"args: ["--password", "{s}"]"#)),
        one(format!("AUTH {s}")),
        one(format!("sent AUTH app {s} to it")),
        one(format!("HELLO 3 AUTH app \"a {s}\"")),
        one(format!(r#"["AUTH", "app", "{s}"]"#)),
        one(format!(r#"["AUTH","app","{s}"]"#)),
        one(format!("[\n  \"AUTH\",\n  \"app\",\n  \"a {s}\"\n]")),
        one(format!(r#"sent [\"AUTH\" , \"app\" , \"a {s}\"]"#)),
        one(format!("AUTH is {s}")),
        // Role DDL.
        one(format!("ALTER ROLE app PASSWORD '{s}'")),
        one(format!("ALTER ROLE app PASSWORD 'a'\n  '{s}' LOGIN")),
        one(format!("ALTER ROLE app PASSWORD E'a'\r\n'b'\r\n'c {s}'")),
        one(format!(r#"ran "CREATE USER app IDENTIFIED BY \"a {s}\"""#)),
        one(format!(r"ran 'ALTER ROLE app PASSWORD \'a {s}\''")),
        one(format!("CREATE USER 'a'@'%' IDENTIFIED BY 'x''{s}'")),
        one(format!("IDENTIFIED WITH caching_sha2_password BY '{s}'")),
        one(format!("IDENTIFIED VIA mysql_native_password USING '{s}'")),
        one(format!("IDENTIFIED VIA a USING 'x' OR b USING '{s}'")),
        // JSON carried inside a string, once and twice escaped.
        one(format!(r#"body: {{\"password\":\"{s}\"}}"#)),
        one(format!(r#"body: {{\"password\" : \"a b {s}\", \"n\":1}}"#)),
        one(format!(r#"body: {{\"password\":\"q\\\"uote {s}\"}}"#)),
        one(format!(r#"body: {{\\\"password\\\":\\\"{s}\\\"}}"#)),
        one(format!(r#"body: {{\\\"password\\\":\\\"a b {s}\\\"}}"#)),
        one(format!(r#"{{\\\"token\\\": \\\"q\\\\\\\"uote {s}\\\"}}"#)),
        one(format!(
            r#"{{\\\\\\\"token\\\\\\\":\\\\\\\"a {s}\\\\\\\"}}"#
        )),
        one(format!(
            r#"body: {{\"STATE_DB_URL\":\"postgres://{s}/x\"}}"#
        )),
        one(format!(r#"{{"tokens": ["a", "{s}"]}}"#)),
        one(format!(r#"{{"secret": {{ "value": "{s}" }}}}"#)),
        one(format!(
            r#"body: {{\"password\":{{\"a\":{{\"b\": 1}}, \"c\": \"{s}\"}}}}"#
        )),
        one(format!(r#"{{"tokens": [["a", "b"], "{s}"]}}"#)),
        // Values on their own lines.
        one(format!("password:\n  {s}")),
        one(format!("password: |\n  first\n  {s}\nhost: db")),
        one(format!("password: |\n  first\n\n  {s}\nhost: db")),
        one(format!(
            "password: >-  # two\r\n\r\n\r\n  a {s}\r\nhost: db"
        )),
        one(pem(&format!("MIIE\n{s}"))),
        one(format!("key: -----BEGIN EC PRIVATE KEY-----\nMIIE\n{s}")),
        // Headers.
        (format!("sent Basic {basic}"), vec![basic.clone()]),
        (format!("sent basic {basic_url}"), vec![basic_url]),
        (
            format!("sent Basic {}", &basic[..basic.len() - 5]),
            vec![basic[..basic.len() - 5].to_owned()],
        ),
        (
            format!("Proxy-Authorization: Basic {basic}"),
            vec![basic.clone()],
        ),
        one(format!(
            r#"Authorization: Digest username="app", realm="a b", nc=1, response="{s}""#
        )),
        one(format!(
            r#"sent \"Authorization: Digest realm=\"a b\", response=\"{s}\"\""#
        )),
        one(format!(
            r#"Authorization: Digest realm="app" , nc = 1,, response = "{s}""#
        )),
        one(format!(
            r#"Authorization: Digest username*=UTF-8''a, response="{s}""#
        )),
        one(format!(
            "Authorization: AWS4-HMAC-SHA256 Credential=AK/x, SignedHeaders=host;date, Signature={s}"
        )),
        one(format!("Authorization: ApiKey {s}")),
        one(format!("authorization=Token {s}")),
        one(format!("authorization: Bearer%20{s}")),
        one(format!("url=/x?h=Bearer%20{s}")),
        one(format!("Cookie: theme=dark; session={s}; lang=en")),
        one(format!("set-cookie: sid={s}; Path=/; HttpOnly")),
        (
            format!("rejected ({service}), {}", &service[..20]),
            vec![service[10..20].to_owned()],
        ),
    ]
}

#[test]
fn no_form_gets_a_credential_past_the_masker() {
    let scrubber = Scrubber::new().expect("patterns compile");
    let leaks: Vec<String> = forms()
        .into_iter()
        .filter_map(|(text, secrets)| {
            let out = scrubber.scrub_str(&text);
            let leaked = secrets.iter().any(|secret| out.contains(secret.as_str()));
            (leaked || !out.contains(REDACTED)).then(|| format!("{text:?} -> {out:?}"))
        })
        .collect();
    assert!(leaks.is_empty(), "leaked:\n{}", leaks.join("\n"));
}

/// Half of it only what quotes, escapes, separates or closes.
const NOISE: &str = r#"[!-~]{0,6}|[\\'"$@/:;,=%#?&|<>(){}\[\]]{0,6}"#;

proptest! {
    /// Any printable password without a space, in each shape a DSN takes, and
    /// with one where the shape has quotes. The `nested` ones are JSON-encoded,
    /// then carried in a string, or in a string in a string.
    #[test]
    fn no_password_survives_in_a_dsn(
        noise in NOISE,
        tail in NOISE,
    ) {
        let s = secret();
        let password = format!("{noise}{s}{tail}");
        let quoted = password.replace('\\', r"\\").replace('\'', r"\'");
        let json = serde_json::json!({ "password": password }).to_string();
        let nested = serde_json::Value::String(json.clone()).to_string();
        let spaced = serde_json::json!({ "password": format!("a {password} b"), "n": 1 }).to_string();
        let nested_spaced = serde_json::Value::String(spaced).to_string();
        let nested_twice = serde_json::Value::String(nested_spaced.clone()).to_string();
        let auth = serde_json::json!(["AUTH", "app", format!("a {password}")]);
        let pretty_auth = serde_json::to_string_pretty(&auth).expect("a list");
        let doubled = password.replace('\'', "''");
        let double_quoted = password.replace('\\', r"\\").replace('"', r#"\""#);
        // `app://…/…@host` is a URL whose path holds an `@`: nothing tells it
        // from a bare `user:password@host`.
        let bare = if password.replace('\\', "").starts_with("//") { &s } else { &password };
        // `--password --x` is two flags.
        let argument = if password.starts_with('-') { &s } else { &password };
        let scrubber = shared().expect("patterns compile");
        for text in [
            format!("connect postgres://app:{password}@db.internal/app failed"),
            format!("dial app:{bare}@tcp(db.internal:3306)/app"),
            format!("proxy app:{bare}@db.internal:6432 refused"),
            format!("host=db password={password} dbname=app"),
            format!("host=db password='{quoted}' dbname=app"),
            format!("password: {password}"),
            format!("sent {json} to it"),
            format!("sent {nested} to it"),
            format!("sent {nested_spaced} to it"),
            format!("sent {nested_twice} to it"),
            format!("sent {pretty_auth} to it"),
            format!("dial user:{bare}@db.example.com refused"),
            format!("GET http://app:{password}@es.example.com:9200/x"),
            format!("password: |\n  first\n\n  a {password}\nhost: db"),
            format!("ALTER ROLE app PASSWORD 'first'\n  '{doubled}' LOGIN"),
            format!("Authorization: Digest realm = \"a b\" , response = \"{double_quoted}\""),
            format!("ALTER ROLE app PASSWORD '{doubled}' LOGIN"),
            format!("ALTER ROLE app PASSWORD E'{quoted}'"),
            format!("ALTER ROLE app PASSWORD $${password}$$"),
            format!("CREATE USER app IDENTIFIED BY '{quoted}'"),
            format!("CREATE USER app IDENTIFIED BY \"{double_quoted}\""),
            format!("CREATE USER app IDENTIFIED VIA x USING '{quoted}'"),
            format!("dial app:{bare}@db.internal refused"),
            format!("password => '{quoted}'"),
            format!("password := {password}"),
            format!("Target {{ password: Some(\"a {double_quoted}\"), n: 1 }}"),
            format!("Authorization: Digest username=\"a b\", response=\"{double_quoted}\""),
            format!("psql --password {argument} -h db"),
            format!("sent AUTH app {password} to it"),
        ] {
            let out = scrubber.scrub_str(&text);
            prop_assert!(!out.contains(&s), "{} -> {}", text, out);
        }
    }
}
