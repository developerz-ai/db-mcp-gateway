//! A mistake that a released 2.x boots with stays a warning until 3.0, so no
//! minor turns a running deployment into a crash loop. `--check` is where it
//! fails: an operator can act on it there without an outage.

use crate::cli_check::gateway;

/// Enough environment to boot, up to a state DB nothing answers for.
const ENV: [(&str, &str); 8] = [
    ("TLS_DISABLED", "true"),
    ("OIDC_ISSUER", "http://127.0.0.1:9"),
    ("OIDC_CLIENT_ID", "deprecations-test"),
    ("ALLOW_INSECURE_SIGNING_KEY", "true"),
    ("GATEWAY_BIND", "127.0.0.2:0"),
    ("METRICS_BIND", "127.0.0.1:0"),
    ("STATE_DB_URL", "postgres://app@127.0.0.1:1/app"),
    ("STATE_DB_CONNECT_TIMEOUT_SECONDS", "0"),
];
const SERVER: &str = "servers:\n  - name: pg\n    kind: postgres\n    host: db\n";

/// The gateway's output with `yaml` as its config, and the file's path.
fn run(yaml: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let config = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config.path(), yaml).unwrap();
    let path = config.path().display().to_string();
    let output = gateway(&[&["--config", path.as_str()], args].concat(), &ENV);
    let out = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    (output.status.code(), out, path)
}

#[test]
fn what_2_x_boots_with_warns_at_boot_and_fails_check() {
    let password = |text: &str| {
        format!(
            "{SERVER}    databases:\n      - name: app\n        role: ro\n        password: \"{text}\"\n"
        )
    };
    let literal = "servers[pg].databases[app].password is not a valid secret reference, so its \
                   text is used as a literal password";
    let large = tempfile::NamedTempFile::new().unwrap();
    let bundle = include_str!("../data/test_ca.pem").repeat(2_000);
    std::fs::write(large.path(), bundle).unwrap();
    // The config, the `line:column` of the key, and what the message says.
    let cases = [
        (
            "logging:\n  stream:\n    - kind: stdout\n      host: syslog.internal\n".to_string(),
            "4:7",
            "`kind: stdout`, which ignores `host`",
        ),
        (
            "logging:\n  stream:\n    - kind: stdout\n      514: port\n".to_string(),
            "4:7",
            "which ignores `514`",
        ),
        (
            "admin:\n  enabled: true\n  group: ops\n  session_max_age_secs: 0\n".to_string(),
            "4:3",
            "session_max_age_secs: 0 refuses every admin session",
        ),
        (
            "admin:\n  enabled: true\n  group: ' ops '\n".to_string(),
            "3:3",
            "admin.group has white space around it",
        ),
        (
            format!("{SERVER}    tls: verify_full\n    tls_ca_file: /\n"),
            "6:5",
            "`tls_ca_file` `/` cannot be read (not a regular file)",
        ),
        (
            format!("{SERVER}    tls: verify_full\n    tls_ca_file: tests/data/test_idp_pub.pem\n"),
            "6:5",
            "`tls_ca_file` `tests/data/test_idp_pub.pem` holds no usable PEM certificate",
        ),
        (
            format!(
                "{SERVER}    tls: verify_full\n    tls_ca_file: {}\n",
                large.path().display()
            ),
            "6:5",
            "is larger than 1 MiB",
        ),
        (password("${ENV:HUNTER2} "), "8:9", literal),
        (password("hunter2-${ENV:PW}"), "8:9", literal),
        (password("${FILE:/run/hunter2"), "8:9", literal),
        (
            format!(
                "{SERVER}    role: ro\n    password: \"hunter2${{ENV:PW}}\"\n    databases: [app]\n"
            ),
            "6:5",
            literal,
        ),
    ];
    // Side by side: each boot waits 5 s for a state DB before it gives up.
    std::thread::scope(|scope| {
        for (yaml, at, says) in &cases {
            scope.spawn(move || warns_then_fails_check(yaml, at, says));
        }
    });
}

/// `yaml` boots with one warning, which says `says` of the key `at`, and
/// `--check` fails with the same.
fn warns_then_fails_check(yaml: &str, at: &str, says: &str) {
    let (_, log, path) = run(yaml, &[]);
    let warnings: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("\"WARN\"") && line.contains("3.0 will not"))
        .collect();
    let [warning] = warnings.as_slice() else {
        panic!("one warning for\n{yaml}\n{log}");
    };
    for needle in [format!("{path}:{at}: "), says.to_string()] {
        assert!(warning.contains(&needle), "{needle}: {warning}");
    }
    // Nothing answers at the state DB's address, and nothing before it failed.
    let reached = log.contains("state DB: failed to connect");
    assert!(reached, "did not boot: {yaml}\n{log}");

    let (code, report, path) = run(yaml, &["--check"]);
    let error = report
        .lines()
        .find(|line| line.starts_with(&format!("error: {path}:{at}: ")))
        .unwrap_or_else(|| panic!("--check passes\n{yaml}\n{report}"));
    assert!(error.contains(says), "{error}");
    assert!(error.contains("3.0 will not"), "{error}");
    assert_eq!(code, Some(1), "{report}");

    let printed = (log + &report).to_lowercase();
    assert!(!printed.contains("hunter2"), "a value leaked: {printed}");
}
