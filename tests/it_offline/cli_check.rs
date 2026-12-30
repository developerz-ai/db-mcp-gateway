//! `--check` golden output: the real binary, a cleared environment, the
//! fixtures in `tests/data/check/`. Regenerate the `.out` files with
//! `UPDATE_GOLDEN=1 cargo test --test it_offline cli_check::` and review the
//! diff.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use crate::common::ports::reserve_port;

const FIXTURES: &str = "tests/data/check";

/// Run the gateway binary from the package root with only `env` set.
pub fn gateway(args: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_clear()
        .envs(env.iter().copied())
        .output()
        .expect("run the gateway binary")
}

/// [`gateway`] with `config` on stdin, as `--config -` reads it.
fn check_stdin(config: &[u8], extra: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"))
        .args(["--config", "-", "--check"])
        .args(extra)
        .env_clear()
        .env("TLS_DISABLED", "true")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("run the gateway binary");
    let mut stdin = child.stdin.take().expect("piped");
    stdin.write_all(config).expect("write the config");
    drop(stdin);
    child.wait_with_output().expect("exit")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf-8 stdout")
}

fn check(fixture: &str, extra: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let path = format!("{FIXTURES}/{fixture}.yaml");
    let mut args = vec!["--config", path.as_str(), "--check"];
    args.extend_from_slice(extra);
    // `from_env` needs TLS settled to load; the state DB default applies.
    let mut env = env.to_vec();
    env.push(("TLS_DISABLED", "true"));
    let output = gateway(&args, &env);
    // A golden must outlive the next release.
    let out = stdout(&output).replace(env!("CARGO_PKG_VERSION"), "<version>");
    (output.status.code().expect("exit code"), out)
}

fn assert_golden(name: &str, actual: &str) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(format!("{name}.out"));
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{}: {err} (UPDATE_GOLDEN=1 writes it)", golden(&path)));
    assert_eq!(actual, expected, "{} differs", golden(&path));
}

fn golden(path: &Path) -> String {
    path.display().to_string()
}

/// `--config` from the flag or `DB_MCP_GATEWAY_CONFIG`, the flag winning;
/// neither is a usage error. Each case is its own process environment.
#[test]
fn config_comes_from_the_flag_or_the_env_var() {
    let good = format!("{FIXTURES}/good.yaml");
    let other = format!("{FIXTURES}/warnings.yaml");
    let env = [
        ("TLS_DISABLED", "true"),
        ("DB_MCP_GATEWAY_CONFIG", good.as_str()),
    ];
    let from_env = stdout(&gateway(&["--check", "--no-secrets"], &env));
    assert!(
        from_env.starts_with(&format!("config: {good}\n")),
        "{from_env}"
    );
    let flag_wins = stdout(&gateway(
        &["--config", &other, "--check", "--no-secrets"],
        &env,
    ));
    assert!(
        flag_wins.starts_with(&format!("config: {other}\n")),
        "{flag_wins}"
    );
    let neither = gateway(&["--check"], &[("TLS_DISABLED", "true")]);
    assert_eq!(neither.status.code(), Some(2), "{neither:?}");
}

#[test]
fn valid_config_without_secrets_passes() {
    let (code, out) = check("good", &["--no-secrets"], &[]);
    assert_golden("good.no-secrets", &out);
    assert_eq!(code, 0, "{out}");
}

/// Every unresolved reference is reported, each naming server, database and
/// tier — not just the first.
#[test]
fn unresolved_secrets_are_all_reported_with_their_site() {
    let (code, out) = check("good", &[], &[]);
    assert_golden("good.secrets", &out);
    assert_eq!(code, 1, "{out}");
}

/// `${ENV:…}` is the credential byte for byte (only `${FILE:…}` trims): a
/// value with a trailing newline, even one that is only a newline, resolves.
#[test]
fn env_values_are_used_byte_for_byte() {
    let (code, out) = check(
        "good",
        &[],
        &[
            ("CHECK_APP_RO_PASSWORD", "\n"),
            ("CHECK_CACHE_PASSWORD", "cache-pw\r\n"),
        ],
    );
    // The fixture's write tier is a `${FILE:…}` that does not exist.
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("write_password (write tier)"), "{out}");
    assert!(!out.contains("CHECK_APP_RO_PASSWORD"), "{out}");
    assert!(!out.contains("CHECK_CACHE_PASSWORD"), "{out}");
}

#[test]
fn warnings_name_tls_inert_constraints_and_unknown_env() {
    let env = [
        ("CHECK_APP_RO_PASSWORD", "set"),
        ("TLS_CERT", "/etc/tls/cert.pem"),
        ("OIDC_ISUER", "https://idp.example.com"),
        ("UNRELATED_VARIABLE", "x"),
    ];
    let (code, out) = check("warnings", &["--no-secrets"], &env);
    assert_golden("warnings", &out);
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("/etc/tls/cert.pem"), "env values never print");
}

/// All independent mistakes in one run; the pasted-password `role` and the
/// production literal are named by field, never echoed.
#[test]
fn invalid_config_reports_every_error_without_values() {
    let (code, out) = check("invalid", &["--no-secrets"], &[]);
    assert_golden("invalid", &out);
    assert_eq!(code, 1, "{out}");
    for secret in ["S3cr3t", "literal-in-production"] {
        assert!(!out.contains(secret), "{secret} leaked:\n{out}");
    }
}

#[test]
fn parse_error_names_position_and_schema_never_the_value() {
    let (code, out) = check("parse_error", &["--no-secrets"], &[]);
    assert_golden("parse_error", &out);
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("hunter2"), "{out}");
}

/// What a CI job parses: one object and nothing beside it, its keys as the
/// golden has them. A file and stdin differ only in how the config is called.
#[test]
fn json_is_one_object_for_a_valid_an_invalid_and_a_deprecated_config() {
    let json = ["--no-secrets", "--json"];
    for (fixture, exit) in [("good", 0), ("invalid", 1)] {
        let (code, out) = check(fixture, &json, &[]);
        assert_golden(&format!("{fixture}.json"), &out);
        assert_eq!(code, exit, "{out}");
    }
    let config = std::fs::read(format!("{FIXTURES}/deprecated.yaml")).expect("fixture");
    let output = check_stdin(&config, &json);
    let out = stdout(&output).replace(env!("CARGO_PKG_VERSION"), "<version>");
    assert_golden("deprecated.json", &out);
    assert_eq!(output.status.code(), Some(1), "{out}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

/// Not a finding about the config: there is none to judge.
#[test]
fn a_config_that_cannot_be_read_from_stdin_is_exit_3() {
    for extra in [&["--no-secrets"][..], &["--no-secrets", "--json"]] {
        let output = check_stdin(b"servers: []\n# \xff\n", extra);
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let error = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(error.contains("read the config from stdin"), "{error}");
    }
}

/// A token pasted where a name goes, in configs that are refused and in one
/// that is not: a CI log shows the place of it, in either format.
#[test]
fn a_pasted_token_is_in_no_output() {
    let token = format!("dbmcp_svc_{}", "0123456789abcdef".repeat(4));
    let server = "servers:\n  - { name: pg, kind: postgres, host: db, databases: [{ name: app, \
                  role: ro, password: '${ENV:PW}' }] }\n";
    for (config, place) in [
        (
            "service_accounts:\n  - { name: TOKEN, group: ci }\n".to_string(),
            "<stdin>:2:5: service_accounts[0]: ",
        ),
        (
            "service_accounts:\n  - { name: bot, group: TOKEN, token: '${ENV:T}' }\n".to_string(),
            "<stdin>:2:5: service_accounts[0]: ",
        ),
        (
            format!(
                "{server}permissions:\n  - group: TOKEN\n    grants:\n      - {{ server: pg, \
                 database: app, action: schema_read, constraints: {{ row_limit: 1 }}, \
                 expires_at: 2020-01-31T18:00:00Z }}\n"
            ),
            "permissions[0].grants[0]: ",
        ),
        (server.replace("PW", "TOKEN"), "servers[pg].databases[app]"),
    ] {
        for format in [&["--no-secrets"][..], &["--no-secrets", "--json"], &[]] {
            let output = check_stdin(config.replace("TOKEN", &token).as_bytes(), format);
            let text = format!("{output:?}");
            assert!(!text.contains(&token), "{text}");
            // As text, a check without secrets lists no reference.
            let unlisted = place.starts_with("servers[") && format == ["--no-secrets"];
            assert_eq!(text.contains(place), !unlisted, "{place}: {text}");
        }
    }
}

#[test]
fn reason_patterns_are_validated_without_disclosing_the_source() {
    const SERVER: &str = "servers:\n  - name: pg\n    kind: postgres\n    host: localhost\n    databases:\n      - { name: app, role: ro, password: fixture }\n";
    let location = regex::Regex::new(r":\d+:\d+").unwrap();
    for section in [
        "permissions:\n  - group: ops\n    grants:\n      - { server: pg, database: app, action: query_read, constraints: { reason_pattern: 'PATTERN' } }\n",
        "constraint_profiles:\n  unused: { reason_pattern: 'PATTERN' }\n",
    ] {
        let y = format!("{SERVER}{section}");
        let good = check_stdin(y.replace("PATTERN", "TASK-[0-9]+").as_bytes(), &["--no-secrets"]);
        assert!(good.status.success(), "{}", stdout(&good));
        let bad = y.replace("PATTERN", "[private-invalid-pattern");
        let output = check_stdin(bad.as_bytes(), &["--no-secrets"]);
        assert_eq!(output.status.code(), Some(1));
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), &bad).unwrap();
        let boot = gateway(&["--config", file.path().to_str().unwrap()], &[("TLS_DISABLED", "true")]);
        assert_eq!(boot.status.code(), Some(1));
        for output in [output, boot] {
            let text = format!("{}{}", stdout(&output), String::from_utf8_lossy(&output.stderr));
            assert!(text.contains("reason_pattern must be"), "{text}");
            assert!(location.is_match(&text), "{text}");
            assert!(!text.contains("private-invalid-pattern"));
        }
    }
}

/// The boot path aggregates the same way: one abort lists every error.
#[test]
fn boot_reports_every_config_error_at_once() {
    let output = gateway(
        &["--config", &format!("{FIXTURES}/invalid.yaml")],
        &[("TLS_DISABLED", "true")],
    );
    assert_eq!(output.status.code(), Some(1));
    let log = stdout(&output);
    assert!(log.contains("7 config errors"), "{log}");
    assert!(!log.contains("S3cr3t"), "{log}");
}

#[test]
fn healthcheck_fails_when_nothing_listens() {
    let bind = format!("127.0.0.1:{}", reserve_port());
    let output = gateway(
        &["--healthcheck"],
        &[("GATEWAY_BIND", &bind), ("TLS_DISABLED", "true")],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stdout(&output));
    assert!(stdout(&output).starts_with("unhealthy:"));
}

/// #397: `--check` runs boot's env parsers and names every variable set to a
/// value boot refuses — never the value. `--no-secrets` does not skip it.
#[test]
fn invalid_environment_is_reported_by_name_only() {
    let env = [
        ("GROUPS_MAX_AGE", "30x"),
        ("SESSION_CACHE_TTL_SECONDS", "soon-hunter2"),
        ("METRICS_BIND", "nowhere-hunter2"),
        ("TRUSTED_PROXIES", "10.0.0.0/99"),
        ("PG_CANCEL_POOL_SIZE", "990099"),
        ("SESSION_TTL_HOURS", "999999"),
        ("ALLOW_INSECURE_SIGNING_KEY", "maybe"),
        ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "forever"),
    ];
    let (code, out) = check("good", &["--no-secrets"], &env);
    assert_golden("env_invalid", &out);
    assert_eq!(code, 1, "{out}");
    for (_, value) in env {
        assert!(!out.contains(value), "{value} leaked:\n{out}");
    }
}

#[test]
fn invalid_groups_max_age_fails_the_check() {
    let (code, out) = check("good", &["--no-secrets"], &[("GROUPS_MAX_AGE", "30x")]);
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("error: environment variable GROUPS_MAX_AGE:"),
        "{out}"
    );
    assert!(!out.contains("30x"), "{out}");
}

/// A valid deployment environment changes nothing: same output as none.
#[test]
fn valid_environment_leaves_the_output_unchanged() {
    let env = [
        ("GROUPS_MAX_AGE", "12h"),
        ("OIDC_SCOPES", "openid email groups"),
        ("OIDC_TOKEN_AUTH_METHOD", "client_secret_basic"),
        ("SESSION_TTL_HOURS", "8"),
        ("REFRESH_TTL_DAYS", "30"),
        ("TRUSTED_PROXIES", "10.0.0.0/8"),
        ("MCP_ALLOWED_ORIGINS", "https://app.example.com"),
        ("METRICS_BIND", "0.0.0.0:9090"),
        ("MAX_CONCURRENT_REQUESTS", "256"),
        ("PG_CANCEL_POOL_SIZE", "2"),
        ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "30"),
    ];
    let (code, out) = check("good", &["--no-secrets"], &env);
    assert_golden("good.no-secrets", &out);
    assert_eq!(code, 0, "{out}");
}

/// The pair is loaded as boot loads it. CI has neither file: that is said, and
/// is no error; a Secret with one of the two is.
#[test]
fn the_served_certificate_is_loaded_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let [cert, key] = ["tls.crt", "tls.key"].map(|name| dir.path().join(name));
    let config = format!("{FIXTURES}/good.yaml");
    let checked = || {
        let env = [
            ("TLS_CERT_PATH", cert.to_str().unwrap()),
            ("TLS_KEY_PATH", key.to_str().unwrap()),
        ];
        let output = gateway(&["--config", &config, "--check", "--no-secrets"], &env);
        let lines = stdout(&output);
        let mut lines = lines.lines().filter(|line| line.contains("TLS_CERT_PATH"));
        (output.status.code(), lines.next().map(str::to_owned))
    };
    let (code, line) = checked();
    assert_eq!(code, Some(0));
    assert!(line.unwrap().starts_with("warning: "));

    let pair = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    std::fs::write(&cert, pair.cert.pem()).unwrap();
    let (code, line) = checked();
    assert_eq!(code, Some(1));
    assert!(line.unwrap().contains("tls.key"));

    std::fs::write(&key, pair.signing_key.serialize_pem()).unwrap();
    assert_eq!(checked(), (Some(0), None));

    std::fs::write(&cert, "-----BEGIN CERTIFICATE-----\nnot base64\n").unwrap();
    let (code, line) = checked();
    assert_eq!(code, Some(1));
    assert!(line.unwrap().starts_with("error: "));
}

/// Required-but-unset settings belong to the deployment, not to the value
/// check: CI runs `--check` without the TLS paths or the IdP.
#[test]
fn unset_required_variables_are_not_errors() {
    let path = format!("{FIXTURES}/good.yaml");
    let output = gateway(&["--config", &path, "--check", "--no-secrets"], &[]);
    let out = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{out}");
    assert!(!out.contains("error:"), "{out}");
}
