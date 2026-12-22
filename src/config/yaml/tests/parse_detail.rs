//! What a parse error adds to its position.

use crate::config::yaml::{ConfigFile, ConfigFileError};

/// Everything a parse error may add to its position, and that none of it is
/// the file's own text.
#[test]
fn a_parse_error_says_what_was_expected_in_its_own_words() {
    let server = |lines: &str| format!("servers:\n  - name: prod\n    host: hunter2\n{lines}");
    let version = env!("CARGO_PKG_VERSION");
    let not_known = |what: &str| format!("gateway {version} does not know this {what}");
    for (yaml, wanted) in [
        // Both ways a config runs ahead of its image: a kind, and a key.
        (server("    kind: hunter2\n"), not_known("value")),
        (
            server("    kind: postgres\n    hunter2: 1\n"),
            not_known("key"),
        ),
        ("hunter2: []\n".to_string(), not_known("key")),
        (server(""), "`kind` is required here".to_string()),
        (
            server("    kind: postgres\n    port: hunter2\n"),
            "not a valid".to_string(),
        ),
        (
            server("    kind: postgres\n    port: 99999\n"),
            "not a valid".to_string(),
        ),
        (
            server("    kind: postgres\n    pool: { max_connections: 0 }\n"),
            "out of range".to_string(),
        ),
        (
            server("    kind: postgres\n    host: hunter2\n"),
            "already set".to_string(),
        ),
        (
            server("    kind: postgres\n---\nservers: []\n"),
            "more than one YAML document".to_string(),
        ),
        (
            server("    kind: postgres\n    password: ${hunter2}\n"),
            "malformed secret reference".to_string(),
        ),
        // A value read through an alias is judged like one written there.
        (
            "servers:\n  - { name: &n hunter2, kind: *n, host: h }\n".to_string(),
            not_known("value"),
        ),
        (
            "servers:\n  - { name: &n hunter2, kind: postgres, host: h, port: *n }\n".to_string(),
            "not a valid".to_string(),
        ),
    ] {
        let err = ConfigFile::from_yaml_str(&yaml).expect_err("must reject");
        let ConfigFileError::Parse { location, .. } = &err else {
            panic!("expected Parse, got {err:?}");
        };
        assert!(location.starts_with(':'), "no position: {err}");
        assert!(err.to_string().contains(&wanted), "{wanted}: {err}");
        assert!(!format!("{err:?}").contains("hunter2"), "leaked: {err:?}");
    }
}
