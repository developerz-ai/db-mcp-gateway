//! What an operator sees when the gateway does not start, from the real
//! binary: one JSON record on stdout with a cause and a remedy, nothing on
//! stderr, and a signal that is honoured while boot still waits.

use std::io::{BufRead as _, BufReader, ErrorKind, Write as _};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::cli_check::gateway;
use crate::common::ports::reserve_port;

/// Enough environment to boot, up to a state DB nothing answers for.
const ENV: [(&str, &str); 8] = [
    ("TLS_DISABLED", "true"),
    ("OIDC_ISSUER", "http://127.0.0.1:9"),
    ("OIDC_CLIENT_ID", "boot-failure-test"),
    ("ALLOW_INSECURE_SIGNING_KEY", "true"),
    ("GATEWAY_BIND", "127.0.0.2:0"),
    ("METRICS_BIND", "127.0.0.1:0"),
    ("STATE_DB_URL", "postgres://app@127.0.0.1:1/app"),
    ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "0"),
];
const EMPTY: &str = "servers: []\npermissions: []\n";

/// Boot with `yaml` and `ENV` as `env` changes it, and return the one record
/// that says why it stopped.
fn boot_failure(yaml: &str, env: &[(&str, &str)]) -> Value {
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), yaml).unwrap();
    let path = config.path().display().to_string();
    let env: Vec<(&str, &str)> = ENV.iter().chain(env).copied().collect();
    let output = gateway(&["--config", &path], &env);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stderr.is_empty(), "unparsed output: {output:?}");
    let failures: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is JSON"))
        .filter(|record: &Value| record["message"] == "gateway failed to start")
        .collect();
    let [failure] = failures.as_slice() else {
        panic!("one failure record: {failures:?}");
    };
    assert_eq!(failure["level"], "ERROR", "{failure}");
    assert_eq!(failure["config_path"], path, "{failure}");
    assert_eq!(failure["version"], env!("CARGO_PKG_VERSION"), "{failure}");
    assert!(
        failure["remedy"]
            .as_str()
            .is_some_and(|text| !text.is_empty()),
        "{failure}"
    );
    failure.clone()
}

fn cause(failure: &Value) -> &str {
    failure["cause"].as_str().expect("cause")
}

/// The value a newer release knows and this one does not, as when a config
/// reaches the pod before the image that understands it.
#[test]
fn a_config_newer_than_the_image_is_one_json_record() {
    let yaml = "servers:\n  - { name: a, kind: from_the_future, host: h }\npermissions: []\n";
    let failure = boot_failure(yaml, &[]);
    assert_eq!(failure["code"], "config_invalid", "{failure}");
    assert!(cause(&failure).contains(":2:"), "names the line: {failure}");
    assert!(
        failure["remedy"].as_str().unwrap().contains("newer image"),
        "{failure}"
    );
}

#[test]
fn an_unmounted_secret_file_is_named_even_with_logging_off() {
    let yaml = "servers:
  - name: pg
    kind: postgres
    host: db.internal
    databases:
      - { name: app, role: ro, password: '${FILE:/nonexistent/app/password}' }
permissions: []
";
    let failure = boot_failure(yaml, &[("RUST_LOG", "off")]);
    assert_eq!(failure["code"], "secret_unresolved", "{failure}");
    assert!(
        cause(&failure).contains("/nonexistent/app/password"),
        "{failure}"
    );
}

#[test]
fn an_unreachable_state_db_never_shows_its_url() {
    let password = ["hun", "ter", "2"].concat();
    let url = format!("postgres://app:{password}@127.0.0.1:1/app");
    let failure = boot_failure(EMPTY, &[("STATE_DB_URL", &url)]);
    assert_eq!(failure["code"], "database_unreachable", "{failure}");
    assert!(!failure.to_string().contains(&password), "{failure}");
}

/// A typo that needs no database is refused before one is waited for, and
/// migrated for a gateway that then does not start.
#[test]
fn a_bad_setting_is_refused_before_the_state_db_is_asked() {
    let not_pem = tempfile::NamedTempFile::new().unwrap();
    let not_pem = not_pem.path().to_str().unwrap();
    let tls = [
        ("TLS_DISABLED", "false"),
        ("TLS_CERT_PATH", not_pem),
        ("TLS_KEY_PATH", not_pem),
    ];
    for (env, code) in [
        (&[("TRUSTED_PROXIES", "nowhere")][..], "environment_invalid"),
        (&[("MCP_ALLOWED_ORIGINS", "nowhere")], "environment_invalid"),
        (&[("PG_CANCEL_POOL_SIZE", "many")], "environment_invalid"),
        (&[("GROUPS_MAX_AGE", "soon")], "environment_invalid"),
        (&tls, "tls_unreadable"),
    ] {
        let failure = boot_failure(EMPTY, env);
        assert_eq!(failure["code"], code, "{env:?}: {failure}");
    }
}

/// Before the state DB is asked as well, or it would be migrated for nothing.
#[test]
fn a_taken_port_names_the_listener() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    for listener in ["METRICS_BIND", "GATEWAY_BIND"] {
        let failure = boot_failure(EMPTY, &[(listener, &addr)]);
        assert_eq!(failure["code"], "listener_failed", "{failure}");
        assert!(cause(&failure).contains(listener), "{failure}");
        assert!(cause(&failure).contains(&addr), "{failure}");
    }
}

/// A pod that will not start is found in CI: every config here keeps boot from
/// serving, and `--check` refuses it for the same reason. A job without the
/// secrets sees those of them that need none.
#[test]
fn what_boot_refuses_the_check_refuses() {
    let token = format!("dbmcp_svc_{}", "0123456789abcdef".repeat(4));
    let accounts = |tokens: [&str; 2]| {
        format!(
            "permissions: [{{ group: ci }}]\nservice_accounts:\n  \
             - {{ name: bot, group: ci, token: '{}' }}\n  \
             - {{ name: twin, group: ci, token: '{}' }}\n",
            tokens[0], tokens[1]
        )
    };
    let sink = |ca_file: &str| {
        format!(
            "logging: {{ stream: [{{ kind: syslog, host: siem, port: 6514, transport: tls, \
             ca_file: {ca_file} }}] }}\n"
        )
    };
    let not_pem = tempfile::NamedTempFile::new().unwrap();
    let not_pem = not_pem.path().display().to_string();
    let store = "permissions_store: { driver: mysql }\n".to_owned();
    let unset = accounts([&token, "${ENV:BOOT_FAILURE_UNSET}"]);
    for (yaml, code, says, needs_secrets) in [
        (unset, "secret_unresolved", "BOOT_FAILURE_UNSET", true),
        (
            accounts([&token, "weak"]),
            "service_token_invalid",
            "service account `twin`: token must be",
            true,
        ),
        (
            accounts([&token, &token]),
            "service_token_invalid",
            "`bot` and `twin` resolve to the same token",
            true,
        ),
        (store, "environment_invalid", "PERMISSIONS_DB_DSN", true),
        (
            sink("/nonexistent/ca.pem"),
            "syslog_ca_invalid",
            "`/nonexistent/ca.pem` could not be read: No such file",
            false,
        ),
        (sink(&not_pem), "syslog_ca_invalid", "holds no PEM", false),
    ] {
        let failure = boot_failure(&yaml, &[]);
        assert_eq!(failure["code"], code, "{failure}");
        assert!(cause(&failure).contains(says), "{failure}");

        let config = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(config.path(), &yaml).unwrap();
        let path = config.path().display().to_string();
        let check = |extra: &[&str]| -> (bool, String) {
            let args = [&["--config", &path, "--check", "--json"], extra].concat();
            let output = gateway(&args, &ENV);
            let report: Value = serde_json::from_slice(&output.stdout).expect("one JSON object");
            assert_eq!(output.status.success(), report["valid"], "{report}");
            (output.status.success(), report["errors"].to_string())
        };
        let (valid, errors) = check(&[]);
        assert!(!valid && errors.contains(says), "{yaml}{errors}");
        let (valid, errors) = check(&["--no-secrets"]);
        assert_eq!(valid, needs_secrets, "{yaml}{errors}");
    }
}

/// Either names the variable, and neither repeats what is in it.
#[test]
fn a_permissions_dsn_that_does_not_parse_is_refused_by_both() {
    let yaml = "permissions_store: { driver: mysql }\n";
    let dsn = ("PERMISSIONS_DB_DSN", "hunter2-is-no-url");
    let failure = boot_failure(yaml, &[dsn]);
    assert_eq!(failure["code"], "database_url_invalid", "{failure}");

    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), yaml).unwrap();
    let path = config.path().display().to_string();
    let output = gateway(&["--config", &path, "--check"], &[ENV[0], dsn]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    for told in [failure.to_string(), format!("{output:?}")] {
        assert!(told.contains("PERMISSIONS_DB_DSN does not parse"), "{told}");
        assert!(!told.contains("hunter2"), "{told}");
    }
}

/// PID 1 has no default signal action, so before boot installed its handler
/// first, a SIGTERM sent while it waited for the state DB was lost. Outside a
/// container the same gap shows as death by signal instead of a clean exit.
/// Until then the public port is taken, and refuses whoever connects: nothing
/// would answer them.
#[test]
fn a_sigterm_while_boot_waits_for_the_state_db_exits_cleanly() {
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), EMPTY).unwrap();
    let public = ("127.0.0.1", reserve_port());
    let mut child = Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"))
        .arg("--config")
        .arg(config.path())
        .env_clear()
        .envs(ENV)
        .env("GATEWAY_BIND", format!("{}:{}", public.0, public.1))
        .env("STATE_DB_CONNECT_TIMEOUT_SECONDS", "300")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (lines, seen) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    let waiting = "state DB not reachable yet";
    while !seen
        .recv_timeout(Duration::from_secs(60))
        .expect("boot reaches the state DB wait")
        .contains(waiting)
    {}
    let refused = std::net::TcpStream::connect(public).expect_err("not serving yet");
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);

    let killed = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(killed.success());
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("still running 20 s after SIGTERM");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(0), "{status:?}");
    let rest: Vec<String> = seen.iter().collect();
    assert!(
        rest.iter()
            .any(|line| line.contains("shutdown signal received")),
        "{rest:?}"
    );
}

/// `--check --json` on stdin: what a CI job runs with the exact image.
fn check_stdin(yaml: &str, git_sha: &str) -> (Option<i32>, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"))
        .args(["--config", "-", "--check", "--no-secrets", "--json"])
        .env_clear()
        .env("GIT_SHA", git_sha)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let report = serde_json::from_slice(&output.stdout).expect("one JSON object");
    (output.status.code(), report)
}

#[test]
fn check_reads_stdin_and_reports_the_build_and_the_secrets_boot_needs() {
    let yaml = "servers:
  - name: pg
    kind: postgres
    host: db.internal
    databases:
      - { name: app, role: ro, password: '${FILE:/etc/gateway/secrets/app/password}' }
permissions: []
permissions_store: { driver: mysql }
";
    let (code, report) = check_stdin(yaml, "e3dccdf");
    assert_eq!(code, Some(0), "{report}");
    assert_eq!(report["valid"], true, "{report}");
    assert_eq!(report["secrets_resolved"], false, "{report}");
    assert_eq!(report["gateway_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["git_sha"], "e3dccdf", "{report}");
    assert_eq!(
        report["secret_refs"],
        serde_json::json!([{
            "used_by": "servers[pg].databases[app].password",
            "file": "/etc/gateway/secrets/app/password",
        }, {
            "used_by": "permissions_store.driver",
            "env": "PERMISSIONS_DB_DSN",
        }])
    );
    assert!(!report["warnings"].as_array().unwrap().is_empty());
}

#[test]
fn check_json_of_an_invalid_config_fails_with_its_errors() {
    let (code, report) = check_stdin(
        "servers:\n  - { name: a, kind: from_the_future }\n",
        "not a commit",
    );
    assert_eq!(report["git_sha"], "unknown", "{report}");
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["valid"], false, "{report}");
    assert_eq!(report["errors"].as_array().unwrap().len(), 1, "{report}");
    assert_eq!(report["secret_refs"], serde_json::json!([]));
}
