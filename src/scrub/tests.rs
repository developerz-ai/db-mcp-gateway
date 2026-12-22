//! What the masker leaves standing. What it must not is in the modules.

mod classes;
mod leaks;
mod random;
mod spellings;

use super::*;

/// No scrub pattern and no ordinary word contains it. Assembled at run time,
/// so no committed line reads as a credential.
fn secret() -> String {
    ["hun", "ter", "2", "zq"].concat()
}

/// Messages that name a credential and hold none, as the gateway, Postgres,
/// MySQL, Mongo and Redis word them.
#[test]
fn ordinary_text_is_byte_identical() {
    let scrubber = Scrubber::new().expect("patterns compile");
    for text in [
        // The gateway.
        "servers[prod].databases[app].password (read tier): secret file `/etc/x` could not be read",
        "servers[prod].databases[app].write_password (write tier): env var `X` referenced in config is unset",
        "servers[k8s].kubernetes.token_file: env var `K8S` is unset",
        "service_accounts[ci].tokens[0]: malformed secret reference: expected `${ENV:NAME}` or `${FILE:/path}`",
        "2 secret reference(s) did not resolve:\nservice_accounts[ci].tokens[1]: env var `X` is unset",
        "secret backend `vault` is not implemented in this build",
        "password reference `env:APP` could not be resolved",
        "set `token:` or `tokens:`, not both",
        "`token:` (or `tokens:`) is required",
        "unknown field `passwrd`, expected one of `password`, `write_password`, `role`",
        "sets `write_role` without `write_password`",
        "invalid OIDC_TOKEN_AUTH_METHOD: expected `client_secret_post` or `client_secret_basic`",
        "SESSION_SIGNING_KEY is unset, empty, shorter than 32 bytes",
        "ID token verification failed",
        "session token is invalid or expired",
        "the `continue` token expired; list again without it",
        "state DB: failed to connect (pool_timed_out; DSN withheld)",
        "use --token-file /run/token",
        "db_mcp_gateway::auth::token::issue",
        "failed to bind METRICS_BIND 127.0.0.1:9090: address in use",
        "tool_calls{outcome=\"forbidden\"} 3",
        // The databases.
        "password authentication failed for user \"app\"",
        "no pg_hba.conf entry for host \"10.0.0.5\", user \"app\", database \"x\", no encryption",
        "fe_sendauth: no password supplied",
        "permission denied for table tokens",
        "Access denied for user 'app'@'10.0.0.5'",
        "Kind: Command failed: Error code 18 (AuthenticationFailed): Authentication failed.",
        "SCRAM failure: Authentication failed.",
        "NOAUTH Authentication required.",
        "WRONGPASS invalid username-password pair or user is disabled.",
        // Words that only look like a marker.
        "bypass: yes, compass=north",
        "3 tests passed, tokens used: 12",
        "2026-01-02T03:04:05Z login by alice@example.com",
        "ALTER ROLE app SET statement_timeout = '30s'",
        r#"{"user.email":"alice@example.com"}"#,
        "identified by its host",
    ] {
        assert_eq!(scrubber.scrub_str(text), text);
    }
}

/// What stands before a marker says what happened; behind it nothing is kept.
/// A login and a token end where they show it. What only reads like one goes
/// too.
#[test]
fn the_text_before_a_credential_survives() {
    let scrubber = Scrubber::new().expect("patterns compile");
    let s = secret();
    let service = ["dbmcp", "svc", "0a0a0a"].join("_");
    for (text, out) in [
        (
            format!("pool app: connect failed: host=db password={s} dbname=app"),
            "pool app: connect failed: host=db password=#",
        ),
        (
            format!("ALTER ROLE app LOGIN PASSWORD '{s}' VALID UNTIL 'z'"),
            "ALTER ROLE app LOGIN PASSWORD#",
        ),
        (
            format!("GET /x\r\nHost: idp\r\nAuthorization: Bearer {s}\r\nAccept: *"),
            "GET /x\r\nHost: idp\r\nAuthorization:#",
        ),
        (
            format!("dial postgres://a:{s}@db.internal/app failed"),
            "dial postgres://#@db.internal/app failed",
        ),
        (
            format!("postgres://a:{s}@db/x?password={s} failed"),
            "postgres://#@db/x?password=#",
        ),
        (
            format!("dial app:{s}@tcp(db:3306)/x: refused"),
            "dial app:#@tcp(db:3306)/x: refused",
        ),
        (
            format!("rejected {service}, then retried"),
            "rejected #, then retried",
        ),
        (
            "Access denied for user 'app'@'db' (using password: YES)".to_owned(),
            "Access denied for user 'app'@'db' (using password:#",
        ),
        (
            "image app:2.9.1@sha256:0f1e2d".to_owned(),
            "image app:#@sha256:0f1e2d",
        ),
        (
            "GET https://idp:8443/login?hint=alice@example.com 404".to_owned(),
            "GET https://#@example.com 404",
        ),
        ("the --password required here".to_owned(), "the --password#"),
        (
            "relation \"public.tokens\" does not exist".to_owned(),
            "relation \"public.tokens#",
        ),
        // Values that read like prose or like a sign.
        ("host=db password==".to_owned(), "host=db password=#"),
        ("sent AUTH failed".to_owned(), "sent AUTH#"),
        ("sent Basic Yjphag".to_owned(), "sent Basic#"),
        ("sent Basic Yjpha".to_owned(), "sent Basic#"),
        (
            "ALTER ROLE app PASSWORD's'".to_owned(),
            "ALTER ROLE app PASSWORD#",
        ),
    ] {
        assert_eq!(scrubber.scrub_str(&text), out.replace('#', REDACTED));
    }
}

#[test]
fn a_field_that_names_a_credential_loses_its_whole_value() {
    let scrubber = Scrubber::new().expect("patterns compile");
    let s = secret();
    let mut event = json!({
        "Passphrase": s,
        "x-access-key": 17,
        "api_keys": ["a", { "b": s }],
        "tokens": { "c": { "d": s } },
        "password": null,
        "cookie": false,
        "argv": ["psql", "-h", "db", "--password", s, "-v"],
        "list": ["a", null, 3, { "bypass": "yes" }],
        "exception": { "type": "InvalidToken", "value": "expired" },
    });
    scrubber.scrub_json(&mut event);
    let masked = json!({
        "Passphrase": REDACTED,
        "x-access-key": REDACTED,
        "api_keys": REDACTED,
        "tokens": REDACTED,
        "password": null,
        "cookie": false,
        "argv": ["psql", "-h", "db", "--password", REDACTED, REDACTED],
        "list": ["a", null, 3, { "bypass": "yes" }],
        "exception": { "type": "InvalidToken", "value": "expired" },
    });
    assert_eq!(event, masked);
}
