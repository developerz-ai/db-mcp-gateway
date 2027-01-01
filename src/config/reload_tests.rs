//! What a refused reload tells the operator, and what it leaves running. The
//! service-token and audit side is `tests/it_db/config_reload.rs`.

use super::*;

const GOOD: &str = "servers:\n  - { name: s, kind: postgres, host: h1 }\n";

fn targets(path: &std::path::Path) -> ReloadTargets {
    std::fs::write(path, GOOD).expect("write");
    let config = ConfigFile::from_file(path).expect("the first config loads");
    ReloadTargets {
        path: path.to_path_buf(),
        config: Arc::new(ArcSwap::from_pointee(config)),
        audit_sinks: Arc::new(ArcSwap::from_pointee(StreamSinks::default())),
        service_tokens: Arc::new(ArcSwap::from_pointee(ServiceTokenStore::default())),
        permissions_cache: PermissionsCache::yaml_only(),
        adapter_registry: AdapterRegistry::new(),
    }
}

#[tokio::test]
async fn a_refused_reload_names_every_reason_and_keeps_the_old_config() {
    let file = tempfile::NamedTempFile::new().expect("temp config");
    let targets = targets(file.path());
    let path = file.path().display();
    let databases = "[{ name: a, role: ro, password: \"${FILE:/nonexistent/a}\" }, \
                     { name: b, role: ro, password: \"${FILE:/nonexistent/b}\" }]";
    for (yaml, reasons) in [
        (
            "servers:\n  - { name: s, kind: duckdb, host: h2 }\n".to_string(),
            vec![
                format!("{path}:2:"),
                format!("gateway {}", env!("CARGO_PKG_VERSION")),
            ],
        ),
        (
            "servers:\n  - { name: s, kind: postgres, host: h2 }\n  - { name: s, kind: postgres, \
             host: \"\" }\n  - { name: t, kind: mysql, host: h2 }\n"
                .to_string(),
            vec![format!("{path}:3:5:"), format!("{path}:4:5:")],
        ),
        (
            format!(
                "servers:\n  - {{ name: s, kind: postgres, host: h2, databases: {databases} }}\n"
            ),
            vec!["/nonexistent/a".to_string(), "/nonexistent/b".to_string()],
        ),
        // The log line is all there is, so the cause is in it.
        (
            GOOD.replace("h1", "h2")
                + "logging: { stream: [{ kind: syslog, host: siem, port: 6514, transport: tls, \
                   ca_file: /nonexistent/ca.pem }] }\n",
            vec![
                "logging.stream[0]: syslog CA file `/nonexistent/ca.pem`".to_string(),
                "No such file".to_string(),
            ],
        ),
        (
            GOOD.replace("h1", "h2")
                + "permissions: [{ group: ci }]\n\
                   service_accounts: [{ name: bot, group: ci, token: weak }]\n",
            vec!["service account `bot`: token must be".to_string()],
        ),
        // What only a restart changes is told before a secret it would need.
        (
            GOOD.replace("h1", "h2") + "permissions_store: { driver: mysql }\n",
            vec!["`permissions_store` is fixed at boot".to_string()],
        ),
    ] {
        std::fs::write(file.path(), &yaml).expect("write");
        let error = reload(&targets).await.expect_err(&yaml).to_string();
        for reason in reasons {
            assert!(error.contains(&reason), "{reason}: {error}");
        }
        assert_eq!(targets.config.load().servers[0].host, "h1", "{yaml}");
    }

    std::fs::write(file.path(), GOOD.replace("h1", "h2")).expect("write");
    reload(&targets).await.expect("a good file still lands");
    assert_eq!(targets.config.load().servers[0].host, "h2");
}

#[tokio::test]
async fn result_keyring_swaps_only_after_all_references_resolve() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let old = tempfile::NamedTempFile::new().unwrap();
    let new = tempfile::NamedTempFile::new().unwrap();
    let targets = targets(file.path());
    std::fs::write(old.path(), "a9".repeat(32)).unwrap();
    let yaml = format!(
        "{GOOD}logging:\n  result_digest:\n    active_key_id: old\n    keys:\n      old: '${{FILE:{}}}'\n",
        old.path().display()
    );
    std::fs::write(file.path(), &yaml).unwrap();
    reload(&targets).await.unwrap();
    let previous = targets.config.load_full();
    let next = yaml.replace("active_key_id: old", "active_key_id: new")
        + &format!("      new: '${{FILE:{}}}'\n", new.path().display());
    std::fs::write(file.path(), next).unwrap();
    assert!(reload(&targets).await.is_err());
    assert!(Arc::ptr_eq(&previous, &targets.config.load_full()));
    std::fs::write(new.path(), "b7".repeat(32)).unwrap();
    std::fs::write(old.path(), "c3".repeat(32)).unwrap();
    let refused = reload(&targets).await.unwrap_err().to_string();
    assert!(refused.contains("use a new key ID"));
    assert!(!refused.contains(&"c3".repeat(32)));
    assert!(Arc::ptr_eq(&previous, &targets.config.load_full()));
    std::fs::write(old.path(), "a9".repeat(32)).unwrap();
    reload(&targets).await.unwrap();
    let live = targets.config.load_full();
    assert_eq!(
        live.logging.result_keys.active(),
        Some(("new", &[0xb7; 32]))
    );
    assert_eq!(live.logging.result_keys.get("old"), Some(&[0xa9; 32]));
    assert_eq!(
        previous.logging.result_keys.active(),
        Some(("old", &[0xa9; 32]))
    );
}
