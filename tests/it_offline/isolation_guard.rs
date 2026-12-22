//! Regression guard for `tests/it_db/`: every module shares one process under
//! plain `cargo test`, so every test there must declare its isolation on the
//! `world` key — `#[serial_test::parallel(world)]`, or `serial(world, state)`
//! for a test whose side effect or count spans the whole state DB,
//! `serial(world, redis)` for one that pauses or counts on the Redis servers,
//! `serial(world)` for one that reaches further. A test with none would run
//! beside a sweep and flake.
//!
//! Nextest ignores those attributes (one process per test), so
//! `.config/nextest.toml` names every `serial(world)` test in its
//! `threads-required = "num-test-threads"` override; the second guard keeps
//! that list and the attributes in step; `bin/regen-serial` rewrites it.
//!
//! The rest, `serial(world, …)` included, run side by side, one process each.
//! That is safe because no two running tests share a state DB or can be given
//! the same port, and those on one store take turns. So the last guards keep
//! every test on the helpers that see to it (`state_db_url`, `reserve_port`)
//! or in its store's group, and the width within what one Postgres accepts.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::audit_assertion_guard::{Item, closure, items, test_sources};
use crate::common::env::{parse_slot, slot_database};

const SERIAL: &str = "#[serial_test::serial(world)]";
const EXCLUSIVE: &str = "threads-required = \"num-test-threads\"";

const ISOLATION: &[&str] = &[
    SERIAL,
    // Alone in one process only. Nextest gives each slot a state DB of its own
    // and lets the Redis tests take turns, so there these run beside the rest.
    "#[serial_test::serial(world, state)]",
    "#[serial_test::serial(world, redis)]",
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

/// 24 tests at a time ran out of Postgres's default 100 connections: one that
/// races callers opens dozens.
const MAX_WIDTH: i64 = 16;
/// What docker-compose.dev.yml starts both Postgres servers with, and how each
/// says so.
const CONNECTIONS: &str = "max_connections=300";
const COMMAND: &str = "command: *postgres-command\n";

/// `(group, filter)` of the tests that share something no name keeps apart:
/// the MySQL store's tables, listed from end to end, the Redis servers, paused
/// and counted on, and one cluster. Each group runs one test at a time, beside
/// the rest.
const TAKING_TURNS: [(&str, &str); 3] = [
    ("mysql", "binary(it_db) & test(/mysql/)"),
    ("redis", "binary(it_db) & test(/redis/)"),
    ("k8s", "binary(it_k8s)"),
];

/// What is wrong with the config's test groups; empty when nothing is.
/// Every other integration test must be in `shared-db`, at a width Postgres
/// can serve. CI's `--profile ci` gets all of it by inheriting `default`.
fn group_faults(config: &str) -> Vec<&'static str> {
    let Ok(config) = toml::from_str::<toml::Value>(config) else {
        return vec!["it is not TOML"];
    };
    let at = |path: &[&str]| {
        path.iter()
            .try_fold(&config, |table, key| table.get(key))
            .cloned()
    };
    let width = |group| at(&["test-groups", group, "max-threads"]).and_then(|w| w.as_integer());
    // The group of the first override, as nextest applies them, that names
    // `filter` and is not limited to a platform.
    let overrides = at(&["profile", "default", "overrides"]);
    let overrides = overrides.as_ref().and_then(toml::Value::as_array);
    let group_of = |filter: &str| {
        overrides?
            .iter()
            .position(|entry| {
                entry.get("filter").and_then(toml::Value::as_str) == Some(filter)
                    && entry.get("platform").is_none()
            })
            .and_then(|index| Some((index, overrides?[index].get("test-group")?.as_str()?)))
    };

    let mut faults = Vec::new();
    if !width("shared-db").is_some_and(|w| (1..=MAX_WIDTH).contains(&w)) {
        faults.push("`shared-db` is wider than Postgres has connections for");
    }
    if TAKING_TURNS
        .iter()
        .any(|&(group, _)| width(group) != Some(1))
    {
        faults.push("`mysql`, `redis` and `k8s` must each run one test at a time");
    }
    let rest = group_of("kind(test)").filter(|&(_, group)| group == "shared-db");
    let in_order = TAKING_TURNS.iter().all(|&(group, filter)| {
        group_of(filter)
            .zip(rest)
            .is_some_and(|((at, found), (rest, _))| found == group && at < rest)
    });
    if !in_order {
        faults.push("the overrides of those groups come first, then `kind(test)` in `shared-db`");
    }
    if at(&["profile", "ci", "inherits"]) != Some("default".into()) {
        faults.push("`[profile.ci]` must inherit `default`");
    }
    faults
}

#[test]
fn test_groups_bound_every_integration_test() {
    let config =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(".config/nextest.toml"))
            .expect(".config/nextest.toml is readable");
    let faults = group_faults(&config);
    assert!(faults.is_empty(), ".config/nextest.toml: {faults:#?}");
    let compose =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docker-compose.dev.yml"))
            .expect("docker-compose.dev.yml is readable");
    assert!(
        compose.contains(CONNECTIONS) && compose.matches(COMMAND).count() == 2,
        "state-db and target-db must each start with `{CONNECTIONS}`: {MAX_WIDTH} tests at a time need it"
    );
}

/// The ways `source` reaches for what other tests hold: a state DB, a port,
/// their tables.
fn sharing(source: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    let reads_url = ["var", "var_os"]
        .iter()
        .any(|read| source.contains(&format!("{read}(\"STATE_DB_URL\")")));
    if reads_url {
        found.push("reads STATE_DB_URL: call `common::env::state_db_url`, this process's own DB");
    }
    // A listener bound to port 0 and asked for its address in one statement
    // is dropped at the end of it, and its port with it.
    let drops_listener = source.split(';').any(|statement| {
        statement
            .split_once(":0\")")
            .is_some_and(|(_, rest)| rest.contains("local_addr()"))
    });
    if drops_listener {
        found.push("picks a port by dropping its listener: call `common::ports::reserve_port`");
    }
    if source.contains("ON ALL TABLES IN SCHEMA public") {
        found.push("grants on other tests' tables, which they drop meanwhile: name your own");
    }
    found
}

#[test]
fn no_test_shares_its_state_db_or_races_for_a_port_or_a_grant() {
    let offenders: Vec<_> = test_sources()
        .into_iter()
        // The helper itself, and this file's own fixtures.
        .filter(|path| !path.ends_with("common/env.rs") && !path.ends_with(file!()))
        .flat_map(|path| {
            let source = fs::read_to_string(&path).expect("test source is UTF-8");
            let found = sharing(&source);
            found.into_iter().map(move |what| (path.clone(), what))
        })
        .collect();
    assert!(offenders.is_empty(), "{offenders:#?}");
}

/// Those groups go by name, so a test on such a store carries it. `(name,
/// what a test on the store calls or names)`.
const NAMED_STORES: [(&str, &[&str]); 2] = [
    ("mysql", &["mysql_pool(", "mysql_dsn("]),
    ("redis", &["Flavor::"]),
];

#[test]
fn every_test_on_a_store_that_takes_turns_is_named_for_it() {
    let items: Vec<Item> = test_sources()
        .iter()
        .flat_map(|path| {
            let source = fs::read_to_string(path).expect("test source is UTF-8");
            items(&path.display().to_string(), &source)
        })
        .collect();
    // Not `redis_target`: its `name()` and `port()` are called the same as
    // everybody's, and a test on it names a `Flavor` in its own file.
    let harness = items
        .iter()
        .map(|item| item.file.clone())
        .filter(|file| file.contains("tests/common/") && !file.ends_with("redis_target.rs"))
        .collect();
    for (store, markers) in NAMED_STORES {
        let on_store: Vec<&Item> = closure(&items, &harness, markers)
            .into_iter()
            .map(|index| &items[index])
            .filter(|item| item.test && item.file.contains("tests/it_db/"))
            .collect();
        assert!(!on_store.is_empty(), "found no test on {store}");
        let unnamed: Vec<_> = on_store
            .iter()
            .filter(|item| !item.file.contains(store) && !item.name.contains(store))
            .map(|item| format!("{}::{}", item.file, item.name))
            .collect();
        assert!(
            unnamed.is_empty(),
            "put `{store}` in these tests' names, or they run beside the others: {unnamed:#?}"
        );
    }
}

#[test]
fn sharing_is_found_and_the_helpers_are_not() {
    let picked = "let port = std::net::TcpListener::bind(\"127.0.0.1:0\")\n\
                  .and_then(|listener| listener.local_addr()).unwrap().port();";
    assert_eq!(sharing(picked).len(), 1);
    assert_eq!(sharing("std::env::var(\"STATE_DB_URL\")").len(), 1);
    assert_eq!(
        sharing("GRANT SELECT ON ALL TABLES IN SCHEMA public TO r").len(),
        1
    );
    let held = "let listener = TcpListener::bind(\"127.0.0.1:0\").await.unwrap();\n\
                let port = listener.local_addr().unwrap().port();\n\
                command.env(\"STATE_DB_URL\", state_db_url());";
    assert!(sharing(held).is_empty());
}

#[test]
fn each_slot_but_the_first_has_its_own_database() {
    let configured = "postgres://gateway:s3cret@localhost:5433/gateway?sslmode=disable";
    assert_eq!(slot_database(configured, 0), (configured.into(), None));
    let (url, database) = slot_database(configured, 3);
    let database = database.expect("a database of its own");
    assert_eq!(
        url,
        format!("postgres://gateway:s3cret@localhost:5433/{database}?sslmode=disable")
    );
}

/// Whatever the configured database is called, a name Postgres would cut, one
/// a URL escapes, or that of another run's slot: no two slots of a run share
/// one, nor do two runs.
#[test]
fn no_two_slots_share_a_database() {
    let configured = |name: &str| format!("postgres://gateway:s3cret@localhost:5433/{name}");
    let sibling = slot_database(&configured("gateway"), 1).1.expect("a slot");
    let names = [
        "gateway".into(),
        "gateway_slot1".into(),
        "n".repeat(63),
        format!("{}m", "n".repeat(62)),
        "my%20state".into(),
        sibling,
    ];
    let mut seen: BTreeSet<String> = names.iter().cloned().collect();
    // In use by the first name's slot 1 already, as it must be.
    assert!(seen.remove(&names[5]));
    for name in &names {
        for slot in 1..=15 {
            let database = slot_database(&configured(name), slot).1.expect("a slot");
            let plain = database
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            assert!(plain && database.len() <= 63, "{database}");
            assert!(seen.insert(database), "{name}: slot {slot} is taken");
        }
    }
}

#[test]
fn outside_nextest_the_slot_is_the_first() {
    assert_eq!(parse_slot(None), 0);
    assert_eq!(parse_slot(Some("7".into())), 7);
}

#[test]
#[should_panic(expected = "is not a slot number")]
fn an_unreadable_slot_is_refused() {
    parse_slot(Some("none".into()));
}

#[test]
fn guard_fires_on_a_test_without_isolation() {
    let bare = "#[tokio::test]\nasync fn t() {}\n";
    assert_eq!(undeclared("x.rs", bare), vec!["x.rs:1"]);
    let declared = "#[tokio::test]\n#[serial_test::parallel(world)]\nasync fn t() {}\n";
    assert!(undeclared("x.rs", declared).is_empty());
    let before = "#[serial_test::serial(world)]\n#[test]\nfn t() {}\n";
    assert!(undeclared("x.rs", before).is_empty());
    let state = "#[test]\n#[serial_test::serial(world, state)]\nfn t() {}\n";
    assert!(undeclared("x.rs", state).is_empty());
    // `state` alone would not keep it from the `parallel(world)` tests.
    let no_world = "#[test]\n#[serial_test::serial(state)]\nfn t() {}\n";
    assert_eq!(undeclared("x.rs", no_world), vec!["x.rs:1"]);
}

#[test]
fn serial_names_come_from_the_fn_after_the_attribute() {
    let source = "#[tokio::test]\n#[serial_test::serial(world)]\nasync fn sweeps() {}\n\
                  #[tokio::test]\n#[serial_test::serial(world, state)]\nasync fn prunes() {}\n\
                  #[tokio::test]\n#[serial_test::parallel(world)]\nasync fn reads() {}\n";
    assert_eq!(serial_tests("m", source), vec!["m::sweeps"]);
}

#[test]
fn group_faults_name_what_drifted() {
    let good = "[test-groups]\nshared-db = { max-threads = 16 }\n\
                mysql = { max-threads = 1 }\nredis = { max-threads = 1 }\n\
                k8s = { max-threads = 1 }\n\
                [[profile.default.overrides]]\nfilter = \"binary(it_db) & test(/mysql/)\"\n\
                test-group = \"mysql\"\n\
                [[profile.default.overrides]]\nfilter = \"binary(it_db) & test(/redis/)\"\n\
                test-group = \"redis\"\n\
                [[profile.default.overrides]]\nfilter = \"binary(it_k8s)\"\ntest-group = \"k8s\"\n\
                [[profile.default.overrides]]\nfilter = \"kind(test)\"\ntest-group = \"shared-db\"\n\
                [profile.ci]\ninherits = \"default\"\n";
    assert_eq!(group_faults(good), Vec::<&str>::new());
    for (from, to) in [
        ("max-threads = 16", "max-threads = 17"),
        (
            "shared-db = { max-threads = 16 }",
            "other = { max-threads = 16 }",
        ),
        ("k8s = { max-threads = 1 }", "k8s = { max-threads = 2 }"),
        ("mysql = { max-threads = 1 }\n", ""),
        ("test(/mysql/)", "test(/mariadb/)"),
        ("redis = { max-threads = 1 }", "redis = { max-threads = 2 }"),
        // Every override is there, but `kind(test)` would match it_k8s first.
        (
            "\"binary(it_k8s)\"\ntest-group = \"k8s\"",
            "\"kind(test)\"\ntest-group = \"shared-db\"",
        ),
        ("\"kind(test)\"", "\"binary(it_db)\""),
        (
            "test-group = \"shared-db\"",
            "test-group = \"shared-db\"\nplatform = { host = \"cfg(windows)\" }",
        ),
        ("inherits", "# inherits"),
    ] {
        let drifted = good.replacen(from, to, 1);
        assert_ne!(drifted, good, "{from}");
        assert_eq!(group_faults(&drifted).len(), 1, "{from} -> {to}");
    }
}
