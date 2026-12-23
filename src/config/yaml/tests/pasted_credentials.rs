//! A credential pasted into the wrong key: neither the boot log nor `--check`
//! repeats it, and the message still says where it is.

use std::path::Path;

use chrono::Utc;
use serde_json::{Value, json};

use crate::config::yaml::ConfigFile;
use crate::config::{ConfigLoadError, Ready, Secrets};

const FULL: &str = include_str!("../../../../tests/data/check/full.yaml");

/// Built, so that no file holds the shape a secret scanner looks for.
fn service_token() -> String {
    format!("dbmcp_svc_{}", "0123456789abcdef".repeat(4))
}

/// What a config is told: every refusal, what boot only warns about, and what
/// each step after the parse refuses.
fn told(yaml: &str) -> Vec<String> {
    match ConfigFile::check_text(yaml, Path::new("c.yml")) {
        Err(refused) => refused
            .into_list()
            .iter()
            .map(ToString::to_string)
            .collect(),
        Ok((config, deprecated)) => {
            let mut told = config.expired_grants(Utc::now());
            told.extend(deprecated.iter().map(ToString::to_string));
            let (_, refused) = Ready::check(config, Secrets::Resolve);
            told.extend(refused.iter().flat_map(ConfigLoadError::lines));
            told
        }
    }
}

/// `(the config, what the one message about it says)`. `TOKEN` stands for the
/// credential.
const PASTED: &[(&str, &[&str])] = &[
    // The token under `name:`, so `token:` is what is missing.
    (
        "service_accounts:\n  - { name: TOKEN, group: ci }\n",
        &["c.yml:2:5: service_accounts[0]:", "is required"],
    ),
    (
        "service_accounts:\n  - { name: TOKEN, group: ci, tokens: [] }\n",
        &["c.yml:2:5: service_accounts[0]:", "at least one token"],
    ),
    (
        "service_accounts:\n  - { name: TOKEN, group: ci, token: a, tokens: [b] }\n",
        &["c.yml:2:5: service_accounts[0]:", "not both"],
    ),
    (
        "service_accounts:\n  - { name: bot, group: TOKEN, token: a }\n",
        &["c.yml:2:5: service_accounts[0]:", "`bot`", "`permissions:`"],
    ),
    (
        "permissions:\n  - { group: TOKEN }\n  - { group: TOKEN }\n",
        &["c.yml:3:5: permissions[1]:", "duplicate permission group"],
    ),
    (
        "permissions:\n  - { user: TOKEN }\n  - { user: TOKEN }\n",
        &["c.yml:3:5: permissions[1]:", "duplicate permission user"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: TOKEN, database: d, action: query_read }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "unknown server"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: TOKEN, action: mint, scope: cluster_wide }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "unknown server"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: TOKEN, database: d, action: query_read, scope: cluster_wide }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "sets `scope:`"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: '*', database: TOKEN, action: query_read }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "unknown database"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: '*', database: '*', except: [TOKEN], action: query_read }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "excepts unknown"],
    ),
    (
        "permissions:\n  - group: ops\n    grants:\n      \
         - { server: '*', database: '*', action: query_read, profile: TOKEN }\n",
        &["c.yml:4:9: permissions[0].grants[0]:", "unknown constraint"],
    ),
    // The config is good but for its age: a warning, which has no position.
    (
        "permissions:\n  - group: TOKEN\n    grants:\n      - { server: '*', database: '*', \
         action: query_read, expires_at: 2020-01-31T18:00:00Z }\n",
        &["permissions[0].grants[0]:", "expired at 2020-01-31"],
    ),
    (
        "admin: { enabled: true, group: ' TOKEN' }\n",
        &["c.yml:1:25:", "admin.group has white space"],
    ),
    (
        "logging: { stream: [{ kind: stdout, TOKEN: 1 }] }\n",
        &["c.yml:1:37:", "logging.stream[0]", "ignores (not shown"],
    ),
    (
        "servers:\n  - { name: pg, kind: postgres, host: h, databases: [{ name: app, role: ro, \
         password: '${ENV:TOKEN}' }] }\n",
        &["servers[pg].databases[app].password", "is unset"],
    ),
    (
        "servers:\n  - { name: pg, kind: postgres, host: h, databases: [{ name: app, role: ro, \
         password: '${FILE:TOKEN}' }] }\n",
        &["servers[pg].databases[app].password", "could not be read"],
    ),
    (
        "logging: { stream: [{ kind: stdout }, { kind: syslog, host: h, port: 1, transport: tls, \
         ca_file: TOKEN }] }\n",
        &["logging.stream[1]: syslog CA file (not shown", "No such"],
    ),
];

/// The shapes a credential is told by, in every key an operator can paste
/// one into and a message would name.
#[test]
fn a_credential_in_the_wrong_key_is_placed_and_not_repeated() {
    let token = service_token();
    let half = &token["dbmcp_svc_".len()..][..40];
    for secret in [token.as_str(), half, "postgres://app:Hunter2@db/app"] {
        for (yaml, says) in PASTED {
            let told = told(&yaml.replace("TOKEN", secret));
            let [message] = told.as_slice() else {
                panic!("one message for\n{yaml}\n{told:#?}");
            };
            assert!(!message.contains(secret), "repeated: {message}");
            assert!(!message.contains("Hunter2"), "repeated: {message}");
            for part in *says {
                // The hex alone has the shape of an account name.
                assert!(message.contains(part), "{part:?} not in {message}");
            }
        }
    }
}

/// A name with the wrong shape is held back whatever it looks like, also by the
/// check that comes after the one that refused it.
#[test]
fn a_misshapen_account_name_is_never_shown() {
    let yaml = "gateway: { env: production }\npermissions: [{ group: ci }]\n\
                service_accounts:\n  - { name: Hunter2, group: ci, token: literal }\n";
    let told = told(yaml);
    assert_eq!(told.len(), 2, "{told:#?}");
    for message in &told {
        assert!(message.starts_with("c.yml:4:5: service_accounts[0]: "));
        assert!(!message.contains("Hunter2"), "{message}");
    }
    assert!(told[1].contains("service_accounts[0].token is an inline literal"));
}

/// Half a token has the shape of an account name, so nothing refuses it before
/// the account's own token is looked at.
#[test]
fn an_account_named_by_half_a_token_is_placed_by_its_index() {
    let half = &service_token()["dbmcp_svc_".len()..][..32];
    let told = told(&format!(
        "permissions: [{{ group: ci }}]\nservice_accounts:\n  - {{ name: {half}, group: ci, \
         token: weak }}\n"
    ));
    assert_eq!(told.len(), 1, "{told:#?}");
    assert!(told[0].contains("service account `0`: token must be"));
    assert!(!told[0].contains(half), "{}", told[0]);
}

/// What a cluster's allowlists name has a shape of its own.
#[test]
fn a_misshapen_cluster_reference_is_placed_by_its_index() {
    let ca = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/test_ca.pem");
    for (list, says) in [
        (
            "job_run: [{ namespace: web, cronjob: ok }, { namespace: Hunter2, cronjob: a }]",
            "`job_run[1].namespace` is not a namespace name",
        ),
        (
            "job_run: [{ namespace: web, cronjob: Hunter2 }]",
            "`job_run[0].cronjob` is not an object name",
        ),
        (
            "mint_service_accounts: [{ namespace: web, name: Hunter2 }]",
            "`mint_service_accounts[0].name` is not an object name",
        ),
    ] {
        let told = told(&format!(
            "servers:\n  - name: k\n    kind: kubernetes\n    host: h\n    \
             kubernetes: {{ ca_file: {ca}, token_file: /t, {list} }}\n"
        ));
        assert_eq!(told.len(), 1, "{told:#?}");
        assert!(told[0].contains("kubernetes server `k`"), "{}", told[0]);
        assert!(told[0].contains(says), "{}", told[0]);
        assert!(!told[0].contains("Hunter2"), "{}", told[0]);
    }
}

/// Every value of a config that uses every key, one at a time, holds the
/// token, while each key beside it is as written, gone or blank: whatever is
/// said then, the token is not in it. A key added to the config is covered as
/// soon as it is in that file, which `cli_config_schema` sees to.
#[test]
fn no_value_of_any_key_is_repeated() {
    let token = service_token();
    let full: Value = serde_saphyr::from_str(FULL).expect("full.yaml parses");
    let mut leaves = Vec::new();
    collect_leaves(&full, String::new(), &mut leaves);
    assert!(leaves.len() > 70, "{leaves:?}");
    let mut refusals = 0;
    for leaf in &leaves {
        let mut pasted = full.clone();
        *pasted.pointer_mut(leaf).expect("the leaf") = json!(token);
        let (parent, _) = leaf.rsplit_once('/').expect("a pointer");
        let keys: Vec<String> = match full.pointer(parent) {
            Some(Value::Object(map)) => map.keys().cloned().collect(),
            _ => Vec::new(),
        };
        let mut texts = vec![pasted.to_string()];
        for key in keys
            .iter()
            .filter(|key| !leaf.ends_with(&format!("/{key}")))
        {
            for beside in [None, Some(json!(""))] {
                let mut changed = pasted.clone();
                let map = changed.pointer_mut(parent).and_then(Value::as_object_mut);
                let map = map.expect("the entry");
                match beside {
                    None => map.remove(key),
                    Some(blank) => map.insert(key.clone(), blank),
                };
                texts.push(changed.to_string());
            }
        }
        for text in texts {
            for message in told(&text) {
                refusals += 1;
                assert!(!message.contains(&token), "{leaf}: {message}");
            }
        }
    }
    assert!(refusals > 500, "{refusals}: the sweep reached no messages");
}

/// Every server and database is named by a token, in the grants too, and any
/// one key of the config is gone or wrong: no message names one.
#[test]
fn no_declared_name_is_repeated() {
    let token = service_token();
    let full: Value = serde_saphyr::from_str(FULL).expect("full.yaml parses");
    let mut named = full.to_string();
    for name in ["prod", "reports", "app", "cluster"] {
        named = named.replace(&format!("{name:?}"), &format!("\"{token}{name}\""));
    }
    let named: Value = serde_json::from_str(&named).expect("still JSON");
    let mut leaves = Vec::new();
    collect_leaves(&named, String::new(), &mut leaves);
    let mut messages = std::collections::BTreeSet::new();
    for leaf in &leaves {
        let (parent, key) = leaf.rsplit_once('/').expect("a pointer");
        let mut without = named.clone();
        if let Some(Value::Object(map)) = without.pointer_mut(parent) {
            map.remove(key);
        }
        messages.extend(told(&without.to_string()));
        let wrong = ["", "*", "postgres", "redis", "kubernetes", "verify_full"].map(Value::from);
        for value in wrong.into_iter().chain([json!(0), json!(true)]) {
            let mut changed = named.clone();
            *changed.pointer_mut(leaf).expect("the leaf") = value;
            messages.extend(told(&changed.to_string()));
        }
    }
    assert!(messages.len() > 100, "{messages:#?}");
    let repeated: Vec<_> = messages.iter().filter(|m| m.contains(&token)).collect();
    assert!(repeated.is_empty(), "{repeated:#?}");
}

fn collect_leaves(value: &Value, at: String, leaves: &mut Vec<String>) {
    match value {
        Value::Object(map) => map
            .iter()
            .for_each(|(key, child)| collect_leaves(child, format!("{at}/{key}"), leaves)),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(index, item)| collect_leaves(item, format!("{at}/{index}"), leaves)),
        _ => leaves.push(at),
    }
}
