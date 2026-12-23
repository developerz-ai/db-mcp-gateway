//! What introduces a credential, in the spellings that drivers, shells, SQL,
//! HTTP, YAML and debug output give it. `§` is the credential.

use serde_json::{Value, json};

use super::secret;
use crate::scrub::{REDACTED, shared};

const SPELLINGS: &[&str] = &[
    // The value of one key holds quotes, separators or the next key.
    r#"{"token":null,"password":"a §"}"#,
    r#"{\"token\":17,\"password\":\"a §\"}"#,
    r#"{"authorization":null,"password":"a §"}"#,
    r#"connect(password="x",token="a §")"#,
    "token=x,password='a §'",
    r#"password="x", token="a §""#,
    r#"password="x";secret='a §'"#,
    r#"{password:"x",token:"a §"}"#,
    r#"password=x,secret={"a": "§"}"#,
    "token=abc&password=§",
    "export PASSWORD='it''s §'",
    r#"Password="a ""b"" §";x=1"#,
    "Pwd={a}}b §};x=1",
    r#"shared_access_key_name=x;shared_access_key="a §""#,
    // Behind a URL, with or without a login in it.
    r#"{"issuer":"https://idp.example.com","password":"pa@§"}"#,
    r#"{"url":"https://h:8443/x","password":"pa@§"}"#,
    r#"{"url":"postgres://u:p@h/db","password":"pa@b §"}"#,
    "jdbc:mysql://u:p@h/db?password=pa@§",
    "connect postgres://app:12§",
    // Brackets in strings, deep nesting, wrappers of a debug format.
    r#"{"tokens": ["a]b", "§"]}"#,
    r#"{"tokens": ["a[b", "§"]}"#,
    r#"{"credentials": {"user": "a}b", "value": "§"}}"#,
    r#"{"secret": {"a": {"b": {"c": {"d": {"e": {"f": 1}}, "g": "§"}}}}}"#,
    "password: {'a': 'it]s', 'b': '§'}",
    r#"T { tokens: Some(["a", "§"]) }"#,
    r#"T { token: Token { raw: "§" } }"#,
    r#"Token { raw: "§" }"#,
    r#"Secret("§")"#,
    r#"[("password", "§")]"#,
    // YAML.
    "host: db\napi_keys:\n  - first\n  - §\n",
    "credentials:\n  app: §\n",
    "credentials:\n- app: x\n  value: §\n",
    "password: !!str §",
    "password: &db §",
    "password: |\n  first\n  §\nend: 1\n",
    "args:\n  - --password\n  - §\n",
    "env:\n  - name: DB_PASSWORD\n    value: §\n",
    r#"{"name":"DB_PASSWORD","value":"§"}"#,
    r#"{"name":"STATE_DB_URL","value":"postgres://§/x"}"#,
    // Whatever stands before a name, is written on to it, or closes it.
    "DB_PASS=§",
    "userpass=§",
    "password_encrypted=§",
    "password_prod=§",
    "password-hash: §",
    "passwordDigest: §",
    r#"{"SecretString":"§"}"#,
    "token_1_value=§",
    "password (new): §",
    "password ?= §",
    "password += §",
    "user[password]=§&x=1",
    "user%5Bpassword%5D=§",
    r#"cfg["password"] = "§""#,
    "q=%7B%22password%22%3A%22§%22%7D",
    "x=1%26pass%3D§",
    r"x=1\u0026pass=§",
    r"{\x22password\x22:\x22§\x22}",
    "\x1b[3mpassword\x1b[0m\x1b[2m=\x1b[0m§",
    r"\u{1b}[3mpassword\u{1b}[0m\u{1b}[2m=\u{1b}[0m§",
    "&quot;password&quot;: &quot;§&quot;",
    "<password>§</password>",
    "<password>\n  §\n</password>",
    r#"<x:Password Type="PasswordText">§</x:Password>"#,
    r"\u003cpassword\u003e§\u003c/password\u003e",
    // Command lines.
    "psql --password § -h db",
    "run --secret-access-key x --access-key §",
    "run --secret-key §",
    "run --private-key §",
    "run --credential §",
    "run --spring.datasource.password §",
    "args [--password, §]",
    r#"["--password", "§"]"#,
    r#"["psql" "--password" "§"]"#,
    "run --password \\\n  §",
    "psql\0--password\0§",
    "q=ALTER+ROLE+app+PASSWORD+%27§%27",
    // SQL.
    "IDENTIFIED WITH 'caching_sha2_password' AS '$A$005$§'",
    "IDENTIFIED WITH 'mysql_native_password' BY '§'",
    "IDENTIFIED WITH caching_sha2_password AS 0x24§",
    "ALTER ROLE app PASSWORD'§'",
    "ALTER ROLE app PASSWORD' §'",
    r#"bad token"§""#,
    r#"bad token" §""#,
    "ALTER ROLE app PASSWORD E'§'",
    "ALTER ROLE app PASSWORD U&'§'",
    "CREATE USER app IDENTIFIED BY'§'",
    "ALTER ROLE app PASSWORD /* c */ '§'",
    "SET PASSWORD FOR app = OLD_PASSWORD('§')",
    "SET PASSWORD FOR 'app'@'%' = '§'",
    "OPTIONS (user 'app', password '§')",
    r#"ran "ALTER ROLE app LOGIN\nPASSWORD '§'""#,
    r#"ran "ALTER ROLE app PASSWORD\n'§'""#,
    r#"ran "ALTER ROLE app PASSWORD 'a'\n'b §'""#,
    r#"ran "CREATE USER app\nIDENTIFIED BY '§'""#,
    // Redis.
    r#"sent "PING\r\nAUTH app §\r\n""#,
    r#""AUTH" "app" "§""#,
    r#"["auth","app","§"]"#,
    r#"db.auth("app", "§")"#,
    "HELLO 3 AUTH app § SETNAME x",
    // HTTP.
    "Authorization: Token  §",
    r#"Authorization: Digest realm="x" response="§""#,
    r#"Authorization: SCRAM-SHA-256 data = "a", §"#,
    "Authorization: Digest a=b, /* c */ §",
    "curl -H 'Authorization: ApiKey §' x",
    "sent Bearer 17|§",
    "url=/x?h=Bearer%2520§",
    "url=/x?h=Bearer+§",
    "url=/x?h=Basic%20YXBwOmF%2B§%3D",
    "url=/x?h=Basic%20YX%2F§",
    r#"sent "x\nBearer §""#,
    "Cookie: prefs=a b; session=§",
    r#"Cookie: prefs="a b"; session=§"#,
    "cookie sid=§",
    "set-cookie: a=b; Expires=Wed, 21 Oct 2026 07:28:00 GMT, session=§; Path=/",
    // Text of a string: the line break is spelled out.
    r#"dump "user=app\npass=§""#,
    r#"dump "user=app\npassword=§""#,
];

#[test]
fn no_spelling_gets_a_credential_past_the_masker() {
    let scrubber = shared().expect("patterns compile");
    let s = secret();
    let mut leaks = Vec::new();
    for spelling in SPELLINGS {
        let text = spelling.replace('§', &s);
        let sent = json!([text]).to_string();
        let logged = Value::String(sent.clone()).to_string();
        for text in [format!("{text} and {s}"), text, sent, logged] {
            let out = scrubber.scrub_str(&text);
            if out.contains(&s) || !out.contains(REDACTED) {
                leaks.push(format!("{text} -> {out}"));
            }
        }
    }
    assert!(leaks.is_empty(), "leaked:\n{}", leaks.join("\n"));
}

/// The same in a tree, where a list or an object is one text and not many.
#[test]
fn a_credential_in_another_item_is_masked() {
    let scrubber = shared().expect("patterns compile");
    let s = secret();
    for mut tree in [
        json!({ "argv": ["psql", "--password", &s, "-h", "db"] }),
        json!({ "argv": ["run", "--secret-key", { "raw": &s }] }),
        json!(["PGPASSWORD=x psql --password", &s]),
        json!(["AUTH", "app", &s]),
        json!(["auth", "app", &s]),
        json!(["HELLO", "3", "AUTH", "app", &s]),
        json!(["Bearer", &s]),
        json!(["password=", &s]),
        json!(["-----BEGIN PRIVATE KEY-----", &s]),
        json!({ "env": [{ "name": "DB_PASSWORD", "value": &s }] }),
        json!({ "name": "STATE_DB_URL", "value": format!("postgres://{s}/x") }),
        json!({ "variable": "DB_PASSWORD", "value": &s }),
        json!(["STATE_DB_URL", format!("postgres://{s}/x")]),
        json!({ "credentials": { "user": "a}b", "value": [{ &s: 1 }] } }),
        json!({ "smtp_pass": &s, "DB_PASS": &s }),
        json!({ "SecretString": &s }),
    ] {
        let before = tree.to_string();
        scrubber.scrub_json(&mut tree);
        assert!(!tree.to_string().contains(&s), "{before} -> {tree}");
    }
}
