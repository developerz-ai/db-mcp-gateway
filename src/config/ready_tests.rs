//! Boot takes the first refusal and `--check` all of them, from one list. The
//! permissions store's DSN is a variable a developer may have set, so its case
//! is `tests/it_offline/boot_failure.rs`, which clears the environment.

use super::*;

const CA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
const NO_PEM: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/check/good.yaml");

fn config(yaml: &str) -> ConfigFile {
    ConfigFile::from_yaml_str(yaml).unwrap_or_else(|err| panic!("{err}\n{yaml}"))
}

fn tls_sink(ca_file: &str) -> String {
    format!(
        "{{ kind: syslog, host: siem, port: 6514, transport: tls, ca_file: {ca_file} }}, \
         {{ kind: stdout }}"
    )
}

/// `accounts` as `(name, token)`, in a group that exists.
fn accounts(accounts: &[(&str, &str)]) -> String {
    let mut yaml = "permissions: [{ group: ci }]\nservice_accounts:\n".to_owned();
    for (name, token) in accounts {
        yaml += &format!("  - {{ name: {name}, group: ci, token: '{token}' }}\n");
    }
    yaml
}

fn good_token() -> String {
    format!("dbmcp_svc_{}", "0123456789abcdef".repeat(4))
}

fn lines(refused: &[ConfigLoadError]) -> Vec<String> {
    refused.iter().flat_map(ConfigLoadError::lines).collect()
}

#[test]
fn result_digest_keys_are_resolved_once_without_exposing_values() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let yaml = format!(
        "logging: {{ result_digest: {{ active_key_id: k, keys: {{ k: '${{FILE:{}}}' }} }} }}",
        file.path().display()
    );
    let key = "a9".repeat(32);
    std::fs::write(file.path(), &key).unwrap();
    let ready = Ready::of(config(&yaml)).unwrap();
    assert!(!format!("{ready:?}").contains(&key));
    std::fs::write(file.path(), "malformed-secret-fixture").unwrap();
    assert_eq!(
        ready.config.logging.result_keys.active(),
        Some(("k", &[0xa9; 32]))
    );
    let error = Ready::of(config(&yaml)).unwrap_err().to_string();
    assert!(error.contains("64 lowercase hexadecimal"));
    assert!(!error.contains("malformed-secret-fixture"));
    let (_, refused) = Ready::check(config(&yaml), Secrets::Resolve);
    let diagnostics = lines(&refused);
    assert_eq!(diagnostics.len(), 1);
    assert!(diagnostics[0].contains("64 lowercase hexadecimal"));
    assert!(!diagnostics[0].contains("malformed-secret-fixture"));
    drop(file);
    assert!(Ready::of(config(&yaml)).unwrap_err().is_unresolved_secret());
    let (skipped, errors) = Ready::check(config(&yaml), Secrets::Skip);
    assert!(errors.is_empty());
    assert!(skipped.logging.result_keys.active().is_none());
}

#[test]
fn result_digest_check_reports_every_bad_key_without_exposing_values() {
    let dir = tempfile::tempdir().unwrap();
    let malformed = dir.path().join("malformed");
    let valid = dir.path().join("valid");
    let secret = "malformed-secret-fixture";
    std::fs::write(&malformed, secret).unwrap();
    std::fs::write(&valid, "a9".repeat(32)).unwrap();
    let yaml = format!(
        "logging: {{ result_digest: {{ active_key_id: valid, keys: {{ \
         a_missing: '${{FILE:{}/missing-a}}', b_malformed: '${{FILE:{}}}', \
         c_missing: '${{FILE:{}/missing-c}}', d_malformed: '${{FILE:{}}}', \
         valid: '${{FILE:{}}}' }} }} }}",
        dir.path().display(),
        malformed.display(),
        dir.path().display(),
        malformed.display(),
        valid.display(),
    );
    let (checked, refused) = Ready::check(config(&yaml), Secrets::Resolve);
    let diagnostics = lines(&refused);
    let expected = [
        ("a_missing", true),
        ("b_malformed", false),
        ("c_missing", true),
        ("d_malformed", false),
    ];
    assert_eq!(diagnostics.len(), expected.len(), "{diagnostics:?}");
    for ((error, line), (id, unresolved)) in refused.iter().zip(&diagnostics).zip(expected) {
        assert!(line.contains(&format!("logging.result_digest.keys[{id}]")));
        assert_eq!(error.is_unresolved_secret(), unresolved);
        assert!(line.contains(if unresolved {
            "secret reference did not resolve"
        } else {
            "expected 64 lowercase hexadecimal characters"
        }));
        assert!(!line.contains(secret));
    }
    assert!(checked.logging.result_keys.active().is_none());
    assert!(checked.logging.result_keys.get("valid").is_none());
    assert_eq!(
        Ready::of(config(&yaml)).unwrap_err().lines(),
        vec![diagnostics[0].clone()]
    );
    let (skipped, refused) = Ready::check(config(&yaml), Secrets::Skip);
    assert!(refused.is_empty());
    assert!(skipped.logging.result_keys.get("valid").is_none());
}

#[test]
fn a_config_with_nothing_wrong_is_ready_with_all_that_is_made_of_it() {
    let yaml = accounts(&[("bot", &good_token())])
        + &format!("logging: {{ stream: [{}] }}\n", tls_sink(CA));
    let ready = Ready::of(config(&yaml)).expect("ready");
    let bot = ready.service_tokens.authenticate(&good_token());
    assert_eq!(bot.expect("the token").user_sub, "service:bot");
    assert!(ready.permissions_dsn.is_none(), "the state DB is the store");
    let (_, refused) = Ready::check(config(&yaml), Secrets::Resolve);
    assert!(refused.is_empty(), "{refused:?}");
}

/// Whatever keeps boot from serving, the check says too, in the same words.
#[test]
fn boot_and_the_check_refuse_the_same() {
    let token = good_token();
    for (yaml, says) in [
        (
            accounts(&[("bot", "${ENV:READY_TEST_UNSET}")]),
            "service_accounts[bot].tokens[0]",
        ),
        (accounts(&[("bot", "weak")]), "service account `bot`"),
        (
            accounts(&[("bot", &token), ("other", &token)]),
            "`bot` and `other` resolve to the same token",
        ),
        (
            format!("logging: {{ stream: [{}] }}\n", tls_sink("/nonexistent/ca")),
            "logging.stream[0]: syslog CA file `/nonexistent/ca` could not be read: No such file",
        ),
        (
            format!("logging: {{ stream: [{}] }}\n", tls_sink(NO_PEM)),
            "holds no PEM certificate",
        ),
    ] {
        let boot = Ready::of(config(&yaml)).expect_err(&yaml).lines();
        let (_, refused) = Ready::check(config(&yaml), Secrets::Resolve);
        assert_eq!(lines(&refused), boot, "{yaml}");
        assert_eq!(boot.len(), 1, "{boot:?}");
        assert!(boot[0].contains(says), "{says:?} not in {boot:?}");
    }
}

/// The CA is a pipe nobody writes to: reading it would keep boot from ever
/// saying what it refused before.
#[test]
fn boot_takes_no_step_after_one_it_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let pipe = dir.path().join("ca.pem");
    let made = std::process::Command::new("mkfifo").arg(&pipe).status();
    assert!(made.unwrap().success());
    let yaml = accounts(&[("bot", "${ENV:READY_TEST_UNSET}")])
        + &format!(
            "logging: {{ stream: [{}] }}\n",
            tls_sink(&pipe.display().to_string())
        );
    let (done, refused) = std::sync::mpsc::channel();
    std::thread::spawn(move || done.send(Ready::of(config(&yaml)).err()));
    let refused = refused.recv_timeout(std::time::Duration::from_secs(20));
    let refused = refused.expect("boot does not wait").expect("refused");
    assert!(refused.is_unresolved_secret(), "{refused:?}");
}

/// One run shows all of it, and a token that does not resolve only once.
#[test]
fn the_check_reports_every_step_and_leaves_out_what_needs_a_secret() {
    let token = good_token();
    let yaml = accounts(&[
        ("unset", "${ENV:READY_TEST_UNSET}"),
        ("weak", "weak"),
        ("bot", &token),
        ("twin", &token),
    ]) + &format!(
        "logging: {{ stream: [{}, {}] }}\n",
        tls_sink("/nonexistent/a"),
        tls_sink("/nonexistent/b")
    );
    let (_, refused) = Ready::check(config(&yaml), Secrets::Resolve);
    let told = lines(&refused);
    let sinks = ["logging.stream[0]", "logging.stream[2]"];
    let expected = [
        "service_accounts[unset].tokens[0]",
        "service account `weak`",
        "service accounts `bot` and `twin`",
    ];
    assert_eq!(told.len(), expected.len() + sinks.len(), "{told:#?}");
    for (line, says) in told.iter().zip(expected.iter().chain(&sinks)) {
        assert!(line.contains(says), "{says:?} not in {line:?}");
    }

    let (_, refused) = Ready::check(config(&yaml), Secrets::Skip);
    let told = lines(&refused);
    assert_eq!(told.len(), sinks.len(), "{told:#?}");
    for (line, says) in told.iter().zip(sinks) {
        assert!(line.contains(says), "{says:?} not in {line:?}");
    }
}
