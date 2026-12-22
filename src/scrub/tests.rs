//! What the masker leaves standing. What it must not is in `leaks`.

mod leaks;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;

use super::*;

/// No scrub pattern and no ordinary word contains it. Assembled at run time,
/// so no committed line reads as a credential.
fn secret() -> String {
    ["hun", "ter", "2", "zq"].concat()
}

/// What the wider patterns must still leave alone: gateway messages and the
/// words that look like a scheme or a key.
#[test]
fn ordinary_text_is_byte_identical() {
    let scrubber = Scrubber::new().expect("patterns compile");
    for text in [
        "basic authentication is not offered",
        "a basic configuration of the gateway",
        "servers[prod].databases[app].password (read tier): secret file `/etc/x` could not be read",
        "servers[k8s].kubernetes.token_file: env var `K8S` is unset",
        "SESSION_SIGNING_KEY is unset, empty, shorter than 32 bytes",
        "bypass: yes, compass=north",
        "password authentication failed for role",
        "tool_calls{outcome=\"forbidden\"} 3",
        "failed to bind METRICS_BIND 127.0.0.1:9090: address in use",
        "2026-01-02T03:04:05Z login by alice@example.com",
        "ALTER ROLE app SET statement_timeout = '30s'",
        r#"{"user.email":"alice@example.com"}"#,
        "GET https://idp.example.com/login?hint=alice@example.com",
        "use --token-file /run/token",
        "NOAUTH Authentication required.",
        "identified by its host",
    ] {
        assert_eq!(scrubber.scrub_str(text), text);
    }
}

/// What reads like a credential goes, harmless or not, and nothing beside it:
/// what is left still says what happened.
#[test]
fn a_harmless_lookalike_is_masked_too() {
    let scrubber = Scrubber::new().expect("patterns compile");
    for (text, out) in [
        ("denied sub:alice@example.com", "denied sub:#@example.com"),
        ("image app:2.9.1@sha256:0f1e2d", "image app:#@sha256:0f1e2d"),
        (
            "GET https://idp:8443/login?hint=alice@example.com 404",
            "GET https://#@example.com 404",
        ),
        ("the --password required here", "the --password # here"),
        (
            "ERR AUTH <password> called without any password configured",
            "ERR AUTH # without any password configured",
        ),
        (
            "a value is required for '--password <PASSWORD>' but none was supplied",
            "a value is required for '--password # but none was supplied",
        ),
    ] {
        assert_eq!(scrubber.scrub_str(text), out.replace('#', REDACTED));
    }
}

/// Masking stops at the value: what an operator needs beside it survives.
#[test]
fn the_neighbours_of_a_masked_value_survive() {
    let scrubber = Scrubber::new().expect("patterns compile");
    let s = secret();
    for (text, kept) in [
        (format!("password='a {s}' dbname=app"), "dbname=app"),
        (format!(r#"{{\"token\":\"{s}\",\"n\":1}}"#), r#"\"n\":1"#),
        (format!("ALTER ROLE app PASSWORD '{s}' LOGIN"), "LOGIN"),
        (format!("password: |\n  {s}\nhost: db"), "host: db"),
        (format!("password: |\n  a\n\n  {s}\n\nhost: db"), "host: db"),
        (
            format!("ALTER ROLE a PASSWORD 'x'\n'{s}' VALID UNTIL 'z'"),
            "VALID UNTIL 'z'",
        ),
        (
            format!(r#"{{\\\"token\\\":\\\"a {s}\\\",\\\"n\\\":1}}"#),
            r#"\\\"n\\\":1"#,
        ),
        (
            format!("[\n  \"AUTH\",\n  \"app\",\n  \"{s}\"\n], took 3 ms"),
            "], took 3 ms",
        ),
        (
            format!("authorization: Digest a = \"b\", c = {s} status=401"),
            "status=401",
        ),
        (format!("postgres://a:{s}@db.internal/app"), "db.internal"),
        (format!("app:{s}@tcp(db:3306)/x"), "tcp(db:3306)"),
        (format!("dial app:{s}@db failed"), "app:"),
        (format!("dial app:{s}@db failed"), "@db failed"),
        (format!("psql --password {s} -h db"), "-h db"),
        (
            format!(r#"T {{ password: Some("a {s}"), port: 1 }}"#),
            "port: 1",
        ),
        (
            format!(r#"body: {{\"password\":{{\"a\":{{\"b\":\"{s}\"}}}} , \"n\":1}}"#),
            r#"\"n\":1"#,
        ),
        (format!("Basic {}", BASE64_STANDARD.encode(&s)), "Basic"),
    ] {
        let out = scrubber.scrub_str(&text);
        assert!(out.contains(kept), "{text:?} -> {out:?}");
    }
}

#[test]
fn json_keys_that_name_a_credential_lose_their_value() {
    let scrubber = Scrubber::new().expect("patterns compile");
    for key in [
        "pass",
        "Passphrase",
        "signing_key",
        "AccountKey",
        "x-access-key",
    ] {
        let mut value = serde_json::json!({ key: secret(), "bypass": "kept" });
        scrubber.scrub_json(&mut value);
        assert_eq!(value[key], REDACTED, "{key}");
        assert_eq!(value["bypass"], "kept");
    }
}
