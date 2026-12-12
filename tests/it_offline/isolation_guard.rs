//! Regression guard for `tests/it_db/`: every module shares one process under
//! plain `cargo test`, so every test there must declare its isolation on the
//! `world` key — `#[serial_test::serial(world)]` for a test with a table-wide
//! or global side effect, `#[serial_test::parallel(world)]` otherwise (see
//! `tests/it_db/main.rs`). A test with neither would run beside a global
//! sweep and flake.
//!
//! Nextest ignores those attributes (one process per test), so
//! `.config/nextest.toml` names every `serial(world)` test in its
//! `threads-required = "num-test-threads"` override; the second guard keeps
//! that list and the attributes in step; `bin/regen-serial` rewrites it.
//! `shared_db_group_runs_one_test_at_a_time` pins the `shared-db` group to a
//! single thread so the port-race flake cannot come back by a config edit.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const SERIAL: &str = "#[serial_test::serial(world)]";
const EXCLUSIVE: &str = "threads-required = \"num-test-threads\"";

const ISOLATION: &[&str] = &[
    "#[serial_test::serial(world)]",
    "#[serial_test::parallel(world)]",
];

fn is_test_attr(line: &str) -> bool {
    line == "#[test]" || line.starts_with("#[tokio::test")
}

/// `file:line` of every test attribute in `source` whose attribute block
/// carries no `world` isolation attribute.
fn undeclared(file: &str, source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let mut offenders = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if !is_test_attr(line) {
            continue;
        }
        let start = lines[..index]
            .iter()
            .rposition(|l| !l.starts_with("#[") && !l.starts_with("//"))
            .map_or(0, |i| i + 1);
        let end = lines[index..]
            .iter()
            .position(|l| !l.starts_with("#[") && !l.starts_with("//"))
            .map_or(lines.len(), |i| index + i);
        let declared = lines[start..end].iter().any(|l| ISOLATION.contains(l));
        if !declared {
            offenders.push(format!("{file}:{}", index + 1));
        }
    }
    offenders
}

fn it_db_sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/it_db");
    let mut sources: Vec<(String, String)> = fs::read_dir(&dir)
        .expect("tests/it_db is readable")
        .map(|entry| entry.expect("tests/it_db entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .map(|path: PathBuf| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .expect("UTF-8 name")
                .to_string();
            (
                name,
                fs::read_to_string(&path).expect("test source is UTF-8"),
            )
        })
        .collect();
    sources.sort();
    sources
}

#[test]
fn every_it_db_test_declares_its_world_isolation() {
    let mut offenders = Vec::new();
    let mut tests_seen = 0;
    for (name, source) in it_db_sources() {
        tests_seen += source.lines().filter(|l| is_test_attr(l.trim())).count();
        offenders.extend(undeclared(&name, &source));
    }
    assert!(tests_seen > 0, "scanned no tests in tests/it_db");
    assert!(
        offenders.is_empty(),
        "these it_db tests declare neither {ISOLATION:?}: {offenders:?}"
    );
}

/// `module::fn` of every test in `source` whose attribute block carries
/// `serial(world)` — the name nextest gives it inside the `it_db` binary.
fn serial_tests(module: &str, source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let mut names = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if *line != SERIAL {
            continue;
        }
        let Some(signature) = lines[index..]
            .iter()
            .find(|l| !l.starts_with("#[") && !l.starts_with("//"))
        else {
            continue;
        };
        let name = signature
            .split("fn ")
            .nth(1)
            .and_then(|rest| rest.split(['(', '<']).next())
            .expect("a serial(world) attribute precedes a fn");
        names.push(format!("{module}::{name}"));
    }
    names
}

/// The `test(=…)` names in the nextest override that makes a test run alone.
fn exclusive_in_nextest(config: &str) -> BTreeSet<String> {
    let block = config
        .split("[[profile.default.overrides]]")
        .skip(1)
        .find(|block| block.contains(EXCLUSIVE))
        .expect("nextest.toml has a num-test-threads override");
    block
        .split("test(=")
        .skip(1)
        .filter_map(|rest| rest.split(')').next())
        .map(str::to_string)
        .collect()
}

#[test]
fn every_serial_world_test_runs_alone_under_nextest() {
    let declared: BTreeSet<String> = it_db_sources()
        .iter()
        .flat_map(|(name, source)| serial_tests(name.trim_end_matches(".rs"), source))
        .collect();
    let config =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(".config/nextest.toml"))
            .expect(".config/nextest.toml is readable");
    let listed = exclusive_in_nextest(&config);
    let missing: Vec<_> = declared.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&declared).collect();
    assert!(
        missing.is_empty() && stale.is_empty(),
        "`.config/nextest.toml`'s num-test-threads override must name exactly the \
         serial(world) tests — add {missing:?}, remove {stale:?}. Fix: run `bin/regen-serial`"
    );
}

/// `max-threads` of the `shared-db` group from the `[test-groups]` table.
fn shared_db_max_threads(config: &str) -> Option<u32> {
    let table = config.split("[test-groups]").nth(1)?.split("\n[").next()?;
    let value = table.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        (key.trim() == "shared-db").then(|| value.trim())
    })?;
    value
        .trim_start_matches('{')
        .trim()
        .strip_prefix("max-threads")
        .and_then(|rest| rest.split_once('='))
        .map(|(_, value)| value.trim().trim_end_matches('}').trim())
        .and_then(|value| value.parse().ok())
}

/// Every `kind(test)` test must land in `shared-db`, and `profile.ci` must inherit
/// `profile.default`; otherwise CI's `--profile ci` run skips the serialization.
fn serial_config_applies_to_every_test_and_to_ci(config: &str) -> bool {
    // Bind the scan to the default profile: an override under another profile
    // would not serialize CI, so it must not satisfy the guard.
    let Some(start) = config.find("[profile.default]") else {
        return false;
    };
    let end = config[start..]
        .find("\n[profile.")
        .map_or(config.len(), |offset| start + offset);
    let default_profile = &config[start..end];
    let catch_all = default_profile
        .split("[[profile.default.overrides]]")
        .skip(1)
        .any(|block| {
            block
                .lines()
                .any(|line| line.trim() == "filter = \"kind(test)\"")
                && block
                    .lines()
                    .any(|line| line.trim() == "test-group = \"shared-db\"")
                && !block.lines().any(|line| {
                    line.split_once('=')
                        .is_some_and(|(key, _)| key.trim() == "platform")
                })
        });
    let ci_inherits_default = config.split("[profile.ci]").nth(1).is_some_and(|block| {
        block.split("\n[").next().is_some_and(|block| {
            block
                .lines()
                .any(|line| line.trim() == "inherits = \"default\"")
        })
    });
    catch_all && ci_inherits_default
}

#[test]
fn shared_db_group_runs_one_test_at_a_time() {
    let config =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(".config/nextest.toml"))
            .expect(".config/nextest.toml is readable");
    assert_eq!(
        shared_db_max_threads(&config),
        Some(1),
        "`[test-groups] shared-db` must stay at `max-threads = 1`: gateway-booting it_db tests \
         choose ports by bind-then-drop, so a higher width lets two POST /mcp to each other's \
         metrics listener and get a bare 404 (boot_network flake). Do not raise it."
    );
    assert!(
        serial_config_applies_to_every_test_and_to_ci(&config),
        "the `kind(test)` catch-all override and `[profile.ci] inherits = \"default\"` must stay: \
         without them CI's `--profile ci` run leaves tests outside the serial group and the \
         gateway port race returns."
    );
}

#[test]
fn guard_fires_on_a_test_without_isolation() {
    let bare = "#[tokio::test]\nasync fn t() {}\n";
    assert_eq!(undeclared("x.rs", bare), vec!["x.rs:1"]);
    let declared = "#[tokio::test]\n#[serial_test::parallel(world)]\nasync fn t() {}\n";
    assert!(undeclared("x.rs", declared).is_empty());
    let before = "#[serial_test::serial(world)]\n#[test]\nfn t() {}\n";
    assert!(undeclared("x.rs", before).is_empty());
}

#[test]
fn serial_names_come_from_the_fn_after_the_attribute() {
    let source = "#[tokio::test]\n#[serial_test::serial(world)]\nasync fn sweeps() {}\n\
                  #[tokio::test]\n#[serial_test::parallel(world)]\nasync fn reads() {}\n";
    assert_eq!(serial_tests("m", source), vec!["m::sweeps"]);
}

#[test]
fn shared_db_width_is_parsed_from_the_group_entry() {
    assert_eq!(
        shared_db_max_threads("[test-groups]\nshared-db = { max-threads = 1 }\n"),
        Some(1)
    );
    assert_eq!(
        shared_db_max_threads("[test-groups]\nshared-db = { max-threads = 4 }\n"),
        Some(4)
    );
    assert_eq!(
        shared_db_max_threads("[profile.default]\nslow-timeout = 1\n"),
        None
    );
}

#[test]
fn serial_config_detects_a_missing_catch_all_or_ci_inheritance() {
    let header = "[profile.default]\nfail-fast = false\n\n";
    let catch_all = "[[profile.default.overrides]]\nfilter = \"kind(test)\"\n\
                    test-group = \"shared-db\"\n\n";
    let good = format!("{header}{catch_all}[profile.ci]\ninherits = \"default\"\nretries = 0\n");
    assert!(serial_config_applies_to_every_test_and_to_ci(&good));
    let no_catch_all = format!(
        "{header}[[profile.default.overrides]]\nfilter = \"binary(it_db)\"\n\
                               test-group = \"shared-db\"\n[profile.ci]\ninherits = \"default\"\n"
    );
    assert!(!serial_config_applies_to_every_test_and_to_ci(
        &no_catch_all
    ));
    let no_inheritance = format!("{header}{catch_all}[profile.ci]\nretries = 0\n");
    assert!(!serial_config_applies_to_every_test_and_to_ci(
        &no_inheritance
    ));
    let moved_to_ci = format!(
        "{header}[profile.ci]\ninherits = \"default\"\n\
                              [[profile.ci.overrides]]\nfilter = \"kind(test)\"\n\
                              test-group = \"shared-db\"\n"
    );
    assert!(!serial_config_applies_to_every_test_and_to_ci(&moved_to_ci));
}

#[test]
fn shared_db_width_ignores_similarly_named_groups() {
    let config =
        "[test-groups]\nshared-db-extra = { max-threads = 1 }\nshared-db = { max-threads = 4 }\n";
    assert_eq!(shared_db_max_threads(config), Some(4));
}

#[test]
fn serial_config_rejects_platform_limited_catch_all() {
    let config = "[profile.default]\n[[profile.default.overrides]]\nfilter = \"kind(test)\"\ntest-group = \"shared-db\"\nplatform = { host = \"cfg(windows)\" }\n[profile.ci]\ninherits = \"default\"\n";
    assert!(!serial_config_applies_to_every_test_and_to_ci(config));
}

#[test]
fn serial_config_rejects_commented_inheritance() {
    let config = "[profile.default]\n[[profile.default.overrides]]\nfilter = \"kind(test)\"\ntest-group = \"shared-db\"\n[profile.ci]\n# inherits = \"default\"\n";
    assert!(!serial_config_applies_to_every_test_and_to_ci(config));
}
