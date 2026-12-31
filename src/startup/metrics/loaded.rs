//! Gauges that say what the process loaded: the build, the config file, the
//! TLS certificate. All held ([`super::held`]) — each changes only on boot or
//! a reload.

use std::ffi::OsStr;
use std::path::Path;

use db_mcp_gateway::config::TlsConfig;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::cert;
use super::held::{held, unix_now_secs};

/// Hex digits of the config hash label: enough to tell two configs apart,
/// short enough to read on a dashboard.
const HASH_BYTES: usize = 6;

const UNKNOWN_SHA: &str = "unknown";

/// The commit this process was built from. The image sets `GIT_SHA` in its
/// runtime environment: compiled in, each commit's own value made every image
/// build recompile the crate. A build that had the variable at compile time
/// still answers for itself when the environment says nothing.
pub(crate) fn git_sha() -> String {
    let runtime = std::env::var_os("GIT_SHA");
    let runtime = runtime.as_deref().map(OsStr::to_string_lossy);
    commit_sha(runtime.as_deref(), option_env!("GIT_SHA")).to_owned()
}

/// The first value that is set, if it looks like a commit. It becomes a metric
/// label and a line of output, so anything else is `unknown`, never repeated.
fn commit_sha<'a>(runtime: Option<&'a str>, compiled: Option<&'a str>) -> &'a str {
    runtime
        .filter(|sha| !sha.is_empty())
        .or(compiled)
        .filter(|sha| (7..=40).contains(&sha.len()) && sha.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or(UNKNOWN_SHA)
}

/// `build_info{version,git_sha}`.
pub(crate) fn record_build_info() {
    held().set_info(
        "build_info",
        vec![
            ("version", env!("CARGO_PKG_VERSION").to_owned()),
            ("git_sha", git_sha()),
        ],
    );
}

/// `process_start_time_seconds`: when this process booted.
pub(crate) fn record_process_start() {
    held().set("process_start_time_seconds", Vec::new(), unix_now_secs());
}

/// Keys whose value is a credential or a reference to one (every
/// `Password`-typed field of the schema). Dropped before hashing: a literal
/// password in the YAML would otherwise make the label a fingerprint a
/// metrics reader could test guesses against.
const CREDENTIAL_KEYS: &[&str] = &["password", "write_password", "token", "tokens"];

/// The files boot has just read. Before it waits for the state DB: after that
/// one of them may be newer than what is served.
pub(crate) async fn record_boot_load(config: &Path, tls: &TlsConfig) {
    record_config_loaded(config).await;
    if let TlsConfig::Enabled { cert_path, .. } = tls {
        record_cert_loaded(cert_path).await;
    }
}

/// After a successful boot load or reload of `path`: the reload timestamp and
/// `config_info{hash}`. The hash is of the file as read now, parsed, with
/// every credential field removed — so a credential-only change (a rotation)
/// leaves it as it was.
pub(crate) async fn record_config_loaded(path: &Path) {
    held().set(
        "config_reload_last_success_timestamp",
        Vec::new(),
        unix_now_secs(),
    );
    let bytes = match tokio::fs::read(path).await {
        Ok(bytes) => bytes,
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "config re-read for its hash failed");
            return;
        }
    };
    match credential_free_hash(&bytes) {
        Some(hash) => held().set_info("config_info", vec![("hash", hash)]),
        // The parse error is not logged: its text can quote the file.
        None => tracing::warn!(path = %path.display(), "config re-read for its hash did not parse"),
    }
}

fn credential_free_hash(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut config: Value = serde_saphyr::from_str_with_options(
        text,
        db_mcp_gateway::config::yaml::non_leaking_options(),
    )
    .ok()?;
    // The file was re-read without typed validation. A key may be pasted
    // anywhere in this block, not only in the expected key map.
    if let Some(Value::Object(logging)) = config.get_mut("logging") {
        logging.shift_remove("result_digest");
    }
    drop_credentials(&mut config);
    serde_json::to_vec(&config)
        .ok()
        .map(|canonical| short_hash(&canonical))
}

fn drop_credentials(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|key, _| !CREDENTIAL_KEYS.contains(&key.as_str()));
            map.values_mut().for_each(drop_credentials);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_credentials),
        _ => {}
    }
}

/// After the served certificate was (re)loaded from `cert_path`. A
/// certificate this cannot parse leaves the gauge as it was: rustls accepted
/// it, so serving is unaffected.
pub(crate) async fn record_cert_loaded(cert_path: &Path) {
    match cert::not_after(cert_path).await {
        Ok(not_after) => held().set("tls_cert_not_after_timestamp", Vec::new(), not_after as f64),
        Err(error) => tracing::warn!(
            %error,
            cert_path = %cert_path.display(),
            "TLS certificate expiry unreadable; tls_cert_not_after_timestamp not updated"
        ),
    }
}

fn short_hash(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .take(HASH_BYTES)
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{UNKNOWN_SHA, commit_sha, credential_free_hash, short_hash};

    const YAML: &str = "servers:
  - name: prod
    kind: postgres
    host: db.internal
    password: server-default
    databases:
      - { name: app, role: ro, password: hunter2, write_role: rw, write_password: s3cret }
service_accounts:
  - { name: bot, group: g, token: dbmcp_svc_abc }
  - { name: bot2, group: g, tokens: [dbmcp_svc_one, dbmcp_svc_two] }
permissions: []
logging:
  result_digest:
    active_key_id: k1
    keys: { k1: pasted-result-secret }
";

    #[test]
    fn the_environment_names_the_commit_before_the_build_does() {
        let (runtime, compiled) = ("e3dccdf", "ae1e2a4ce54af2e72a20b24a5617ae1e2a4ce54a");
        assert_eq!(commit_sha(Some(runtime), Some(compiled)), runtime);
        assert_eq!(commit_sha(None, Some(compiled)), compiled);
        assert_eq!(commit_sha(Some(""), Some(compiled)), compiled);
        assert_eq!(commit_sha(None, None), UNKNOWN_SHA);
    }

    /// Junk in the environment is reported as such, not papered over with
    /// the compiled value: the two then disagree about what is running.
    #[test]
    fn a_value_that_is_no_commit_is_refused() {
        let too_long = "a".repeat(41);
        for junk in [
            "unknown",
            "e3dccd",
            "e3dccdf\"} 1",
            "e3dccdf\n",
            "é3dccdf",
            too_long.as_str(),
        ] {
            assert_eq!(
                commit_sha(Some(junk), Some("ae1e2a4")),
                UNKNOWN_SHA,
                "{junk:?}"
            );
            assert_eq!(commit_sha(None, Some(junk)), UNKNOWN_SHA, "{junk:?}");
        }
    }

    #[test]
    fn config_hash_ignores_every_credential_field() {
        let hash = credential_free_hash(YAML.as_bytes()).unwrap();
        for (secret, other) in [
            ("server-default", "x1"),
            ("hunter2", "x2"),
            ("s3cret", "x3"),
            ("dbmcp_svc_abc", "x4"),
            ("dbmcp_svc_two", "x5"),
            ("pasted-result-secret", "x6"),
        ] {
            let changed = YAML.replace(secret, other);
            assert_eq!(
                credential_free_hash(changed.as_bytes()).unwrap(),
                hash,
                "{secret}"
            );
        }
        let renamed = YAML.replace("host: db.internal", "host: db2.internal");
        assert_ne!(credential_free_hash(renamed.as_bytes()).unwrap(), hash);
        let malformed = YAML
            .replace("active_key_id: k1", "active_key_id: pasted-key-id")
            .replace("keys: { k1: pasted-result-secret }", "unknown: pasted-key");
        assert_eq!(credential_free_hash(malformed.as_bytes()).unwrap(), hash);
    }

    #[test]
    fn config_hash_is_a_short_stable_hex_prefix() {
        let hash = short_hash(b"servers: []\n");
        assert_eq!(hash.len(), 12);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(hash, short_hash(b"servers: []\n"));
        assert_ne!(hash, short_hash(b"servers: [] \n"));
    }
}
