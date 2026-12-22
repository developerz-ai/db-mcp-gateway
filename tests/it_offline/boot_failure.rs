//! What an operator sees when the gateway does not start, from the real
//! binary: one JSON record on stdout with a cause and a remedy, nothing on
//! stderr, and a signal that is honoured while boot still waits.

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::cli_check::gateway;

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

#[test]
fn a_taken_port_names_the_listener() {
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = taken.local_addr().unwrap().to_string();
    let failure = boot_failure(EMPTY, &[("METRICS_BIND", &addr)]);
    assert_eq!(failure["code"], "listener_failed", "{failure}");
    assert!(cause(&failure).contains("METRICS_BIND"), "{failure}");
    assert!(cause(&failure).contains(&addr), "{failure}");
}

/// PID 1 has no default signal action, so before boot installed its handler
/// first, a SIGTERM sent while it waited for the state DB was lost. Outside a
/// container the same gap shows as death by signal instead of a clean exit.
#[test]
fn a_sigterm_while_boot_waits_for_the_state_db_exits_cleanly() {
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), EMPTY).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"))
        .arg("--config")
        .arg(config.path())
        .env_clear()
        .envs(ENV)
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
