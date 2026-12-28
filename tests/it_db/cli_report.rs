//! `report` against a state DB of its own, seeded row by row: each section of
//! the JSON, the text form, a role that may only read, and the window the log
//! does not reach back to. The command is run as an operator runs it.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::audit_state_support::ScratchDatabase;
use crate::common::audit::latest_audit;
use crate::common::env::{mysql_dsn, mysql_pool};
use crate::common::gateway::GatewayBuilder;
use crate::common::pg_target::ensure_read_role;
use crate::common::{mongo_target, pg_target};
use db_mcp_gateway::exec::k8s::{ClusterError, selector};
use db_mcp_gateway::exec::sql_guard::check_sql;
use db_mcp_gateway::exec::{Access, mongo, redis};
use db_mcp_gateway::state;
use db_mcp_gateway::state::permissions::mysql::MysqlPermissionsRepo;
use db_mcp_gateway::state::permissions::pg::PgPermissionsRepo;
use db_mcp_gateway::state::permissions::{
    DbType, GrantAction, GrantTarget, PermissionsGrant, PermissionsSeed,
};
use db_mcp_gateway::tools::run_query;
use serde_json::{Value, json};
use sqlx::{Connection, Executor, MySqlPool, PgConnection, PgPool};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

/// In every column a report must never print.
const PRIVATE: &str = "private-marker";
/// In every place an error message repeats something of a call: a name, a value,
/// an argument. Its first letters are looked for, so that half of it counts.
const TYPED: &str = "zqxhunter2";
const TWO: NonZeroU32 = NonZeroU32::new(2).expect("2 is non-zero");

const CONFIG: &str = r#"
servers:
  - name: prod
    kind: postgres
    host: db.example.internal
    tls: insecure
    databases:
      - { name: app, role: ro, password: p, write_role: rw, write_password: p }
      - { name: billing, role: ro, password: p }
      - { name: archive, role: ro, password: p }
permissions:
  - group: engineers
    grants:
      - { server: prod, database: app, action: query_read }
      - { server: prod, database: billing, action: query_read }
      - { server: prod, database: "*", except: [app, billing], action: query_read }
  - group: bots
    grants:
      - { server: prod, database: app, action: query_write }
service_accounts:
  - { name: bot, group: bots, token: "${ENV:UNSET_TOKEN}" }
  - { name: idle-bot, group: bots, token: "${ENV:UNSET_TOKEN}" }
"#;

struct Log {
    scratch: ScratchDatabase,
    pool: PgPool,
}

impl Log {
    async fn create() -> Self {
        let scratch = ScratchDatabase::create().await;
        let pool = state::connect(&scratch.url, TWO).await.expect("migrates");
        Self { scratch, pool }
    }

    async fn drop(self) {
        self.pool.close().await;
        self.scratch.drop_database().await;
    }

    /// Insert `call` as it stands: the audit writer would stamp it `now()`.
    async fn add(&self, call: Call) -> String {
        let request_id = Uuid::new_v4().to_string();
        if let Some(access) = call.access {
            sqlx::query(
                "INSERT INTO audit_call_intents (request_id, occurred_at, user_sub, user_email, \
                   tool, server_name, database_name, access, sql, reason) \
                 VALUES ($1, now() - make_interval(mins => $2), $3, $4, $5, 'prod', $6, $7, $4, $4)",
            )
            .bind(&request_id)
            .bind(call.minutes_ago)
            .bind(call.user_sub)
            .bind(PRIVATE)
            .bind(call.tool)
            .bind(call.database)
            .bind(access)
            .execute(&self.pool)
            .await
            .expect("seed an intent");
        }
        sqlx::query(
            "INSERT INTO audit_calls (id, request_id, occurred_at, user_sub, user_email, groups, \
               tool, server_name, database_name, sql, reason, params, outcome, elapsed_ms, \
               error_message, upstream_run_id) \
             VALUES ($1, $2, now() - make_interval(mins => $3), $4, $5, $6, $7, 'prod', $8, $5, \
                     $5, to_jsonb(ARRAY[$5::text]), $9, $10, $11, $12)",
        )
        .bind(Uuid::new_v4())
        .bind(&request_id)
        .bind(call.minutes_ago)
        .bind(call.user_sub)
        .bind(PRIVATE)
        // The reaper does not know them.
        .bind((call.outcome != "abandoned").then(|| json!(call.groups)))
        .bind(call.tool)
        .bind(call.database)
        .bind(call.outcome)
        .bind(call.elapsed_ms)
        .bind(call.message)
        .bind(call.run)
        .execute(&self.pool)
        .await
        .expect("seed a call");
        request_id
    }

    /// A refused call with `message`, which only its test knows.
    async fn add_refusal(&self, message: &str) {
        self.add_with(
            refused(ALICE, "syntax_error", ""),
            "error_message = $2",
            message,
        )
        .await;
    }

    /// `call`, with what a [`Call`] does not hold: `column` is set with `$2`.
    async fn add_with(&self, call: Call, column: &'static str, value: &str) {
        let request_id = self.add(call).await;
        let sql = format!("UPDATE audit_calls SET {column} WHERE request_id = $1");
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(request_id)
            .bind(value)
            .execute(&self.pool)
            .await
            .expect("seed the rest of a call");
    }

    /// A call before every window, without which no grant is judged.
    async fn reaches_back(&self) {
        self.add(BEFORE).await;
    }
}

/// One audit row; the fields a case does not name are a read that worked.
#[derive(Clone, Copy)]
struct Call {
    minutes_ago: i32,
    user_sub: &'static str,
    groups: &'static [&'static str],
    run: Option<&'static str>,
    tool: &'static str,
    database: &'static str,
    access: Option<&'static str>,
    outcome: &'static str,
    elapsed_ms: Option<i64>,
    message: Option<&'static str>,
}

const ALICE: Call = Call {
    minutes_ago: 1,
    user_sub: "alice",
    groups: &["engineers"],
    run: None,
    tool: "run_query",
    database: "app",
    access: Some("read"),
    outcome: "success",
    elapsed_ms: Some(10),
    message: None,
};

/// Older than the default window.
const BEFORE: Call = Call {
    minutes_ago: 15 * 24 * 60,
    user_sub: "carol",
    ..ALICE
};

const BOT: Call = Call {
    user_sub: "service:bot",
    groups: &["bots"],
    run: Some("run-1"),
    ..ALICE
};

fn refused(call: Call, outcome: &'static str, message: &'static str) -> Call {
    Call {
        outcome,
        message: Some(message),
        access: None,
        elapsed_ms: None,
        ..call
    }
}

async fn report(url: &str, config: &str, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), config).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_db-mcp-gateway"));
    command
        .args(["report", "--config"])
        .arg(file.path())
        .args(args)
        .env_clear()
        .env("STATE_DB_URL", url)
        .envs(env.iter().copied());
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    let text = String::from_utf8(text).unwrap();
    assert!(!text.contains(PRIVATE), "{text}");
    (output.status.code().unwrap(), text)
}

async fn json_report(url: &str, args: &[&str], env: &[(&str, &str)]) -> Value {
    let args = [&["--json"], args].concat();
    let (code, text) = report(url, CONFIG, &args, env).await;
    assert_eq!(code, 0, "{text}");
    serde_json::from_str(&text).unwrap_or_else(|err| panic!("{err}: {text}"))
}

/// `list`, by the value of `key`.
fn by<'v>(list: &'v Value, key: &str, value: &str) -> &'v Value {
    let items = list["items"].as_array().expect("a list");
    let found = items.iter().find(|item| item[key] == value);
    found.unwrap_or_else(|| panic!("no {key} = {value} in {list}"))
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn calls_and_callers_are_counted_inside_the_window() {
    let log = Log::create().await;
    for (minutes_ago, elapsed_ms) in [(50, 10), (40, 20), (30, 30), (20, 4000)] {
        let elapsed_ms = Some(elapsed_ms);
        log.add(Call {
            minutes_ago,
            elapsed_ms,
            ..ALICE
        })
        .await;
    }
    log.add(refused(
        BOT,
        "forbidden",
        "no grants for this server/database",
    ))
    .await;
    log.add(BEFORE).await;

    let found = json_report(&log.scratch.url, &[], &[]).await;
    let one_day = json_report(&log.scratch.url, &["--since", "20d"], &[]).await;
    log.drop().await;

    assert_eq!(found["since"], "14d");
    assert_eq!(found["retention_days"], 90);
    assert!(found["log_starts"].as_str() < found["from"].as_str());
    assert_eq!(
        found["calls"],
        json!({ "total": 2, "cut": false, "items": [
            { "tool": "run_query", "outcome": "success", "calls": 4,
              "p50_ms": 20, "p95_ms": 4000, "max_ms": 4000 },
            { "tool": "run_query", "outcome": "forbidden", "calls": 1,
              "p50_ms": null, "p95_ms": null, "max_ms": null },
        ]})
    );
    assert_eq!(found["callers"]["total"], 2);
    let alice = by(&found["callers"], "user_sub", "alice");
    assert_eq!((&alice["calls"], &alice["errors"]), (&json!(4), &json!(0)));
    let bot = by(&found["callers"], "user_sub", "service:bot");
    assert_eq!((&bot["calls"], &bot["errors"]), (&json!(1), &json!(1)));
    assert!(bot["last_call"].is_string());
    assert_eq!(
        one_day["callers"]["total"], 3,
        "a wider window reaches carol"
    );
}

/// Two refusals that differ only in names and numbers are one line, and what
/// each caller did next is that caller's own next call: the run counts, since
/// agents share a service account.
#[tokio::test]
#[serial_test::parallel(world)]
async fn refusals_are_folded_and_followed_to_the_callers_next_call() {
    let log = Log::create().await;
    let sleep = "SQL rejected by gateway: function `pg_sleep` at line 3, column 17 is not allowed";
    let import = "SQL rejected by gateway: function `lo_import` at line 1, column 8 is not allowed";
    let missing = "42P01 relation does not exist: orders";
    let at = |minutes_ago, call| Call {
        minutes_ago,
        ..call
    };
    let schema = |call| Call {
        tool: "describe_schema",
        ..call
    };
    for call in [
        at(60, refused(ALICE, "forbidden_sql", sleep)),
        at(59, schema(ALICE)),
        at(58, refused(ALICE, "forbidden_sql", import)),
        at(57, schema(ALICE)),
        at(56, ALICE),
        at(55, refused(BOT, "forbidden_sql", sleep)),
        // Another run of the same account: not what run-1 did next.
        at(
            54,
            Call {
                run: Some("run-2"),
                ..BOT
            },
        ),
        at(53, refused(BOT, "undefined_object", missing)),
        at(52, refused(BOT, "undefined_object", missing)),
    ] {
        log.add(call).await;
    }
    let found = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    assert_eq!(
        found["refusals"],
        json!({ "total": 2, "cut": false, "items": [
            { "outcome": "forbidden_sql",
              "message": "function … is not allowed",
              "calls": 3, "callers": 2, "next_succeeded": 2, "next_none": 0,
              "next_tool": "describe_schema" },
            { "outcome": "undefined_object", "message": "42P01 relation does not exist",
              "calls": 2, "callers": 1, "next_succeeded": 0, "next_none": 1,
              "next_tool": "run_query" },
        ]})
    );
}

/// Only a call that began once the refusal was recorded can be an answer to it:
/// not one that was already running, though its row is written later, and not
/// one begun beside the refused call.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_call_begun_before_the_refusal_is_no_follow_up() {
    let log = Log::create().await;
    let ran = |minutes_ago, minutes: i64, call| Call {
        minutes_ago,
        elapsed_ms: Some(minutes * 60_000),
        ..call
    };
    let refusal = refused(ALICE, "syntax_error", "42601 syntax error");
    // From 20 minutes ago to 10.
    log.add(ran(10, 10, refusal)).await;
    log.add(ran(5, 25, ALICE)).await;
    log.add(ran(14, 1, ALICE)).await;
    log.add(ran(9, 2, ALICE)).await;
    let alone = json_report(&log.scratch.url, &[], &[]).await;
    let explain = Call {
        tool: "explain",
        ..ALICE
    };
    log.add(ran(1, 8, explain)).await;
    log.add(ran(2, 1, ALICE)).await;
    let followed = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    let next = |found: &Value| {
        let refusal = &found["refusals"]["items"][0];
        ["next_none", "next_succeeded", "next_tool"].map(|key| refusal[key].clone())
    };
    assert_eq!(next(&alone), [json!(1), json!(0), Value::Null]);
    assert_eq!(next(&followed), [json!(0), json!(1), json!("explain")]);
}

/// A row can be written while the report starts, with a later time than the end
/// it states.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_row_after_the_window_is_in_no_section() {
    let log = Log::create().await;
    log.reaches_back().await;
    let before = json_report(&log.scratch.url, &[], &[]).await;
    let later = |call| Call {
        minutes_ago: -5,
        ..call
    };
    log.add(later(ALICE)).await;
    log.add(later(BOT)).await;
    log.add(later(refused(ALICE, "syntax_error", "42601 syntax error")))
        .await;
    log.add(later(Call {
        outcome: "abandoned",
        ..BOT
    }))
    .await;
    let after = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    assert_eq!(before["calls"]["total"], 0);
    assert_eq!(before["grants"]["unneeded"]["total"], 4);
    for section in [
        "calls",
        "refusals",
        "callers",
        "abandoned",
        "slowest",
        "grants",
    ] {
        assert_eq!(after[section], before[section], "{section}");
    }
}

/// A refused `run_query` argument, as `tools::args::parse_arguments` words it
/// and cuts it.
fn bad_arguments(changed: Value) -> String {
    let mut args = json!({ "server": "s", "database": "d", "sql": "SELECT 1" });
    for (name, value) in changed.as_object().unwrap() {
        args[name] = value.clone();
    }
    let err = serde_json::from_value::<run_query::Arguments>(args).unwrap_err();
    let mut message = format!("invalid arguments: {err}");
    message.truncate(256);
    message
}

fn refused_sql(sql: &str) -> String {
    let err = check_sql(sql, Access::ReadOnly).unwrap_err();
    format!("SQL rejected by gateway: {err}")
}

fn refused_mongo(command: &str) -> String {
    let err = mongo::rejector::validate_command(command).unwrap_err();
    format!("query rejected by gateway: {err}")
}

fn refused_redis(command: &str) -> String {
    let err = redis::rejector::validate_command(command).unwrap_err();
    format!("command rejected by gateway: {err}")
}

/// Messages about the arguments of a call, each with the line it is shown as.
/// The files that word them are named in `src/state/audit/report/shapes.rs`.
fn argument_messages() -> Vec<(String, &'static str)> {
    let long = format!("[\"alice@example.com\", \"{}\"]", TYPED.repeat(40));
    let matcher = json!([{ "label": format!("{TYPED}/name"), "value": TYPED }]);
    let matcher: Vec<selector::Matcher> = serde_json::from_value(matcher).unwrap();
    let not_a_label = selector::log_query("web", None, &matcher, &[], &[]).unwrap_err();
    vec![
        (
            bad_arguments(json!({ "params": format!("[\"alice@example.com\", \"{TYPED}\"]") })),
            "invalid arguments: invalid type: …, expected a sequence",
        ),
        // Cut before it says what was expected.
        (
            bad_arguments(json!({ "params": long })),
            "invalid arguments: invalid type",
        ),
        (
            bad_arguments(json!({ "limit": format!("it's `{TYPED}`") })),
            "invalid arguments: invalid type: …, expected u32",
        ),
        // Only the end is serde's.
        (
            bad_arguments(json!({ "dry_run": format!("{TYPED}, expected a sequence") })),
            "invalid arguments: invalid type: …, expected a boolean",
        ),
        (
            bad_arguments(json!({ "limit": -5 })),
            "invalid arguments: invalid value: …, expected u32",
        ),
        (
            bad_arguments(json!({ "fence": TYPED })),
            "invalid arguments: invalid type: …, expected struct FenceArg",
        ),
        (
            bad_arguments(json!({ TYPED: 1 })),
            "invalid arguments: unknown field",
        ),
        (
            bad_arguments(json!({ "fence": { "key": TYPED } })),
            "invalid arguments: missing field",
        ),
        (
            format!("invalid arguments: unknown variant `{TYPED}`, expected `pods` or `nodes`"),
            "invalid arguments: unknown variant",
        ),
        (
            format!("`{TYPED}` exceeds 65536 bytes"),
            "`…` exceeds … bytes",
        ),
        (
            format!("`{TYPED}` contains a control character"),
            "`…` contains a control character",
        ),
        (
            format!("`columns` names `{TYPED}` twice"),
            "`columns` names … twice",
        ),
        (
            "`params[3]` ($4): 70000 bytes of JSON; at most 65536".to_string(),
            "`params[…]` …: … bytes of JSON",
        ),
        (format!("unknown tool: {TYPED}"), "unknown tool"),
        (
            not_a_label,
            "a `matchers` label holds letters, digits and `_`",
        ),
        (
            format!(
                "`matchers` must not name `{TYPED}`: the gateway sets it to this server's own cluster"
            ),
            "`matchers` must not name …: the gateway sets it",
        ),
        (
            format!(
                "write fence is stale: key \"{TYPED}\\\"{TYPED}\" is at epoch 7, this call holds 6"
            ),
            "write fence is stale",
        ),
    ]
}

/// The statement of a call, refused by the gateway or by its target.
fn statement_messages() -> Vec<(String, &'static str)> {
    let target = |text: &str| format!("the target DB rejected the SQL: {text}");
    vec![
        (
            format!("42P01 relation does not exist: {TYPED}"),
            "42P01 relation does not exist",
        ),
        (
            format!(r#"42P01 relation does not exist: "a ""{TYPED}"" it's"."{TYPED}""#),
            "42P01 relation does not exist",
        ),
        (
            target(&format!("42601 syntax error: {TYPED}")),
            "42601 syntax error",
        ),
        (
            target("42883 operator does not exist for these types: ->>"),
            "42883 operator does not exist for these types",
        ),
        (target("22999 data exception"), "22… data exception"),
        (
            "catalog query was rejected: 57P05 statement rejected by the database".to_string(),
            "… statement rejected by the database",
        ),
        (
            format!(
                "column does not exist: {TYPED}, {TYPED}; describe_schema lists the table's columns"
            ),
            "column does not exist",
        ),
        (
            target(&format!("40324 unrecognized pipeline stage: ${TYPED}")),
            "40324 unrecognized pipeline stage",
        ),
        (
            target(&format!(
                "26 collection `{TYPED}` does not exist in this database"
            )),
            "26 collection … does not exist",
        ),
        // Redis answers in its own words, and quotes the command.
        (
            target(&format!(
                "ERR unknown command 'X', with args beginning with: '{TYPED}'"
            )),
            "ERR",
        ),
        (
            refused_sql(&format!("SELECT pg_read_file('{TYPED}')")),
            "function … is not allowed",
        ),
        (
            refused_sql(&format!("SELECT {TYPED} FROM pg_stat_activity")),
            "relation … is not allowed",
        ),
        (
            refused_sql(&format!("DROP TABLE {TYPED}")),
            "statement … is not allowed",
        ),
        (
            refused_sql(&format!("SELECT 1 FROM WHERE {TYPED}")),
            "could not parse SQL",
        ),
        (
            refused_mongo(&format!(r#"{{"{TYPED}": 1}}"#)),
            "mongo command … is not in the read-only allow set",
        ),
        (
            refused_mongo(&format!(r#"{{"find": "users", "{TYPED}": 1}}"#)),
            "mongo command … does not allow top-level field",
        ),
        (
            refused_redis(&format!(r#"["{TYPED}"]"#)),
            "redis command … is not in the read-only allowlist",
        ),
        (
            refused_redis(&format!(r#"["SCAN", "0", "{TYPED}", "1"]"#)),
            "redis command … does not allow option",
        ),
    ]
}

/// The place a call names, and what became of it.
fn target_messages() -> Vec<(String, &'static str)> {
    let note = "access: write; the statement may have committed";
    vec![
        (
            format!("`{TYPED}` is a kubernetes cluster and holds no database; run_query is for database servers"),
            "`…` is a kubernetes cluster and holds no database",
        ),
        (
            "your grants on this database do not cover sample_table".to_string(),
            "your grants on this database do not cover …",
        ),
        (
            format!("no cluster_read grant on that namespace; on this server yours covers: {TYPED}, api and 3 more"),
            "no … grant on that namespace",
        ),
        (
            format!("a call without a `namespace` spans the whole cluster, which needs a cluster_wide cluster_read grant; on this server yours covers the namespaces: {TYPED}"),
            "a call without a `namespace` spans the whole cluster",
        ),
        (
            format!("no mint grant on this server; you hold one on: {TYPED}"),
            "no … grant on this server",
        ),
        (
            format!("this server has no `loki_url` configured; logs_query works on: {TYPED}"),
            "this server has no `loki_url` configured",
        ),
        (
            format!("the cluster's RBAC does not let the gateway's service account `list` `pods` in namespace `{TYPED}`"),
            "the cluster's RBAC does not let the gateway's service account",
        ),
        (
            format!("{} ({note}); the Job is named {TYPED}", ClusterError::Timeout),
            "the cluster API did not answer in time",
        ),
        (
            ClusterError::Status(502).to_string(),
            "the cluster API answered HTTP",
        ),
        (
            "query exceeded the configured statement_timeout (30000 ms); narrow the query, or on Postgres check its plan with explain".to_string(),
            "query exceeded the configured statement_timeout",
        ),
        (
            format!("tool outcome undefined_object: 42P01 relation does not exist: {TYPED} ({note})"),
            "tool outcome …",
        ),
        // No message of this build, whatever it looks like.
        (
            format!("a message of another release about {TYPED}"),
            "(a message this build does not know)",
        ),
    ]
}

/// What a line shows of an error message is the gateway's own words: nothing a
/// caller typed, quoted or not, whole or cut short.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refusal_never_repeats_what_the_caller_typed() {
    for cases in [argument_messages(), statement_messages(), target_messages()] {
        let log = Log::create().await;
        let mut expected = BTreeMap::new();
        for (message, line) in &cases {
            log.add_refusal(message).await;
            *expected.entry(line.to_string()).or_insert(0) += 1;
        }
        let whole = json_report(&log.scratch.url, &[], &[]).await;
        for (message, _) in &cases {
            if let Some(at) = message.find(TYPED) {
                log.add_refusal(&message[..at + 6]).await;
            }
        }
        let cut = json_report(&log.scratch.url, &[], &[]).await;
        let (_, text) = report(&log.scratch.url, CONFIG, &[], &[]).await;
        log.drop().await;

        let refusals = whole["refusals"]["items"].as_array().unwrap();
        let shown = refusals.iter().map(|refusal| {
            let line = refusal["message"].as_str().unwrap().to_string();
            (line, refusal["calls"].as_i64().unwrap())
        });
        assert_eq!(shown.collect::<BTreeMap<_, _>>(), expected);
        for printed in [whole.to_string(), cut.to_string(), text] {
            assert!(!printed.contains(&TYPED[..3]), "{printed}");
            assert!(!printed.contains("alice@example.com"), "{printed}");
        }
        // Every line there is, was read.
        assert_eq!(cut["refusals"]["cut"], false);
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn grants_and_service_accounts_nobody_used_are_listed() {
    let log = Log::create().await;
    log.reaches_back().await;
    let repo = PgPermissionsRepo::new(log.pool.clone());
    let [used, unused] = store_grants(&repo, "alice", "").await;
    let expired = store_unreadable_grant(&repo, &used).await;
    sqlx::query("UPDATE permissions_grants SET expires_at = now() WHERE id = $1")
        .bind(expired)
        .execute(&log.pool)
        .await
        .unwrap();
    // Covered by the first `engineers` grant and by the store's one on `app`.
    log.add(ALICE).await;
    // A refused call needs no grant.
    log.add(Call {
        database: "billing",
        ..refused(ALICE, "forbidden_sql", "there is no statement to run")
    })
    .await;
    // A `query_write` grant that only ever read.
    log.add(BOT).await;

    let found = json_report(&log.scratch.url, &[], &[]).await;
    // An `explain` of a write leaves no `rows_affected`: the intent tells.
    log.add(Call {
        tool: "explain",
        access: Some("write"),
        ..BOT
    })
    .await;
    let after_a_write = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    let grants = &found["grants"];
    assert_eq!(grants["not_judged"], Value::Null);
    assert_eq!(
        grants["silent_service_accounts"],
        json!(["service:idle-bot"])
    );
    let nobody = [
        ("permissions[0].grants[1]".to_string(), Value::Null),
        ("permissions[0].grants[2]".to_string(), Value::Null),
        (unused.id.to_string(), Value::Null),
    ];
    let only_read = ("permissions[1].grants[0]".to_string(), json!("query_read"));
    assert_eq!(unneeded(&found), [&nobody[..], &[only_read]].concat());
    assert_eq!(unneeded(&after_a_write), nobody);
    assert_ne!(used.id, unused.id);
    assert_eq!(
        *by(&grants["unneeded"], "grant", "permissions[0].grants[2]"),
        json!({ "grant": "permissions[0].grants[2]", "group": "engineers", "user": null,
                "server": "prod", "database": "*", "except": ["app", "billing"], "scope": null,
                "action": "query_read", "expires_at": null, "used_for": null })
    );
    let stored = by(&grants["unneeded"], "grant", &unused.id.to_string());
    assert_eq!(stored["user"], "alice");
}

/// Each listed grant and what it was used for.
fn unneeded(found: &Value) -> Vec<(String, Value)> {
    let items = found["grants"]["unneeded"]["items"].as_array().unwrap();
    let entry = |item: &Value| item["grant"].as_str().unwrap().to_string();
    let pairs = items
        .iter()
        .map(|item| (entry(item), item["used_for"].clone()));
    pairs.collect()
}

/// A grant is listed only where the rows prove it: a call that reached its
/// target needed one whatever became of it, and so did a listing of a server.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_is_judged_by_what_the_rows_prove() {
    let log = Log::create().await;
    log.reaches_back().await;
    let schema = Call {
        tool: "describe_schema",
        database: "billing",
        ..ALICE
    };
    // Mongo's `detail: full` reads documents, and its row says so.
    let read = "db_type = 'mongo', sql = $2";
    let sampled = "billing.users [detail=full, sampled ≤ 100 docs per collection]";
    log.add_with(schema, read, sampled).await;
    // A write that may have committed, by a gateway that stopped. The row names
    // no group, so the limits on it may have been the engineers'.
    log.add(Call {
        access: Some("write"),
        outcome: "abandoned",
        elapsed_ms: None,
        ..BOT
    })
    .await;
    let found = json_report(&log.scratch.url, &[], &[]).await;
    let listing = Call {
        tool: "list_databases",
        access: None,
        ..ALICE
    };
    log.add_with(listing, "database_name = nullif('', $2)", "")
        .await;
    let after_a_listing = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    let wildcard = "permissions[0].grants[2]".to_string();
    assert_eq!(unneeded(&found), [(wildcard.clone(), Value::Null)]);
    assert_eq!(
        unneeded(&after_a_listing),
        [(wildcard, json!("schema_read"))]
    );
}

const TARGETS: &str = "servers:
  - name: pg
    kind: postgres
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - name: app
        role: dbmcp_test_ro
        password: ro-dev-only
        write_role: app
        write_password: app-dev-only
  - name: docs
    kind: mongo
    host: localhost
    port: __MONGO_PORT__
    tls: insecure
    databases: [{ name: app, role: app, password: app-dev-only }]
";

/// One call of each kind that a grant on a database lets in: its tool, server,
/// further arguments, and the action that allows it.
fn granted_calls() -> [(&'static str, &'static str, Value, &'static str); 12] {
    let read = json!({ "sql": "SELECT 1" });
    // Let in, whatever the target makes of it.
    let write = json!({ "sql": "INSERT INTO report_no_such_table VALUES (1)" });
    let fence = json!({ "fence": { "key": Uuid::new_v4(), "epoch": 1 } });
    [
        ("describe_schema", "pg", json!({}), "schema_read"),
        (
            "describe_schema",
            "docs",
            json!({ "detail": "full" }),
            "query_read",
        ),
        ("table_stats", "pg", json!({}), "schema_read"),
        ("db_activity", "pg", json!({}), "schema_read"),
        ("run_query", "pg", read.clone(), "query_read"),
        ("run_query", "pg", write.clone(), "query_write"),
        ("explain", "pg", read, "query_read"),
        ("explain", "pg", write, "query_write"),
        (
            "sample_table",
            "pg",
            json!({ "table": "report_no_such_table" }),
            "query_read",
        ),
        ("cancel_query", "pg", json!({}), "query_read"),
        ("advance_fence", "pg", fence, "query_write"),
        ("get_query_history", "pg", json!({}), "history_read"),
    ]
}

/// The gateway itself says whose grants take part in a call: beside the one that
/// allows it, a grant that demands a reason makes the call fail without one, or
/// it does not. The report lists just the others as unused.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_grant_that_took_part_in_a_call_is_not_unused() {
    ensure_read_role().await;
    let log = Log::create().await;
    log.reaches_back().await;
    let (mut probes, mut blocks, mut accounts) = (Vec::new(), String::new(), String::new());
    for (n, (tool, server, args, action)) in granted_calls().into_iter().enumerate() {
        for beside in ["schema_read", "query_read", "query_write", "history_read"] {
            // Boot refuses a write grant on Mongo.
            if (server, beside) == ("docs", "query_write") {
                continue;
            }
            let account = format!("probe-{n}-{}", beside.replace('_', "-"));
            let token = format!("dbmcp_svc_{0}{0}", Uuid::new_v4().simple());
            let grant = |action: &str, constraints: &str| {
                format!(
                    "      - {{ server: {server}, database: app, action: {action}{constraints} }}\n"
                )
            };
            blocks += &format!("  - group: {account}\n    grants:\n");
            blocks += &grant(action, "");
            blocks += &grant(beside, ", constraints: { require_reason: true }");
            accounts += &format!("  - {{ name: {account}, group: {account}, token: {token} }}\n");
            let mut args = args.clone();
            args["server"] = json!(server);
            args["database"] = json!("app");
            probes.push((account, token, tool, args));
        }
    }
    let targets = pg_target::config_yaml(&mongo_target::config_yaml(TARGETS));
    let yaml = format!("{targets}permissions:\n{blocks}service_accounts:\n{accounts}");
    let gateway = GatewayBuilder::new(&yaml).spawn(log.pool.clone()).await;

    let mut took_part = Vec::new();
    for (account, token, tool, mut args) in probes {
        let subject = format!("service:{account}");
        if tool == "cancel_query" {
            args["request_id"] = json!(own_intent(&log.pool, &subject).await);
        }
        let outcome = async |args: &Value| {
            let request = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                  "params": { "name": tool, "arguments": args } });
            let sent = reqwest::Client::new()
                .post(format!("{}/mcp", gateway.url))
                .bearer_auth(&token)
                .json(&request)
                .send();
            assert!(sent.await.unwrap().status().is_success());
            let row = latest_audit(&log.pool, &subject, tool, &account).await;
            row.outcome.as_str()
        };
        let without_reason = outcome(&args).await;
        args["reason"] = json!("probe");
        let with_reason = outcome(&args).await;
        assert!(
            ![
                "forbidden",
                "forbidden_sql",
                "invalid_arguments",
                "reason_required"
            ]
            .contains(&with_reason),
            "{account}, {tool}: {with_reason}"
        );
        took_part.push((account, without_reason == "reason_required"));
    }
    let (code, text) = report(&log.scratch.url, &yaml, &["--json"], &[]).await;
    log.drop().await;

    assert_eq!(code, 0, "{text}");
    let found: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(found["grants"]["unneeded"]["cut"], false);
    let listed = unneeded(&found);
    // What the report says of a grant, if it lists it.
    let verdict = |block: usize, grant: usize| {
        let entry = format!("permissions[{block}].grants[{grant}]");
        listed.iter().find(|(listed, _)| *listed == entry)
    };
    let mut wrong = Vec::new();
    for (block, (account, took_part)) in took_part.iter().enumerate() {
        // The first grant allowed the call, with no more than it takes: listed
        // for a lesser action, it would be advice that takes the call away.
        if let Some((_, used_for)) = verdict(block, 0) {
            wrong.push(format!("{account}: allowed the call, used_for {used_for}"));
        }
        let unused = verdict(block, 1).is_some_and(|(_, used_for)| used_for.is_null());
        if unused == *took_part {
            wrong.push(format!("{account}: took part {took_part}, unused {unused}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A request of `subject` that it may cancel.
async fn own_intent(pool: &PgPool, subject: &str) -> Uuid {
    let request = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_call_intents (request_id, user_sub, user_email, tool, server_name, \
           database_name, access) VALUES ($1, $2, 'x', 'run_query', 'pg', 'app', 'read')",
    )
    .bind(request.to_string())
    .bind(subject)
    .execute(pool)
    .await
    .expect("seed an intent");
    request
}

/// `query_read` for `user_sub` on the databases `app` and `billing` of `prod`,
/// each with `suffix` on its name.
async fn store_grants(
    repo: &dyn PermissionsSeed,
    user_sub: &str,
    suffix: &str,
) -> [PermissionsGrant; 2] {
    let user = repo.upsert_user(user_sub, "a@example.com", &[]).await;
    let user = user.unwrap();
    let grant = async |name: &str| {
        let name = format!("{name}{suffix}");
        let database = repo.create_database("prod", &name, DbType::Postgres).await;
        let target = GrantTarget::Specific {
            database_id: database.unwrap().id,
        };
        let grant = repo.create_grant(user.id, target, GrantAction::QueryRead, json!({}));
        grant.await.unwrap()
    };
    [grant("app").await, grant("billing").await]
}

/// What the resolver passes over unread: a grant that has expired, with
/// constraints that nobody can read.
async fn store_unreadable_grant(repo: &dyn PermissionsSeed, like: &PermissionsGrant) -> Uuid {
    let constraints = json!({ "row_limit": "many" });
    let target = like.target.clone();
    let grant = repo.create_grant(like.user_id, target, GrantAction::HistoryRead, constraints);
    grant.await.unwrap().id
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn abandoned_and_slow_calls_are_named_by_their_request() {
    let log = Log::create().await;
    let abandoned = Call {
        access: Some("write"),
        outcome: "abandoned",
        elapsed_ms: None,
        ..BOT
    };
    let abandoned = log.add(abandoned).await;
    let mut slow = Vec::new();
    for elapsed_ms in 1..=12 {
        let elapsed_ms = Some(elapsed_ms * 100);
        slow.push(
            log.add(Call {
                elapsed_ms,
                ..ALICE
            })
            .await,
        );
    }
    let timed_out = Call {
        elapsed_ms: Some(30_000),
        ..refused(
            ALICE,
            "timeout",
            "query exceeded the configured statement_timeout (30000 ms)",
        )
    };
    log.add(timed_out).await;
    let found = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    let lost = by(&found["abandoned"], "request_id", &abandoned);
    assert_eq!(lost["access"], "write");
    assert_eq!(
        (&lost["tool"], &lost["database"]),
        (&json!("run_query"), &json!("app"))
    );
    // They have a list of their own.
    assert_eq!(found["refusals"]["total"], 1);
    assert_eq!(
        found["refusals"]["items"][0]["message"],
        "query exceeded the configured statement_timeout"
    );

    let slowest = found["slowest"].as_array().unwrap();
    let ids = slowest
        .iter()
        .map(|call| call["request_id"].as_str().unwrap());
    assert!(ids.eq(slow.iter().rev().take(10)), "{slowest:?}");
    assert_eq!(slowest[0]["elapsed_ms"], 1200);
    assert_eq!(slowest[0]["server"], "prod");
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn the_text_form_has_every_section() {
    let log = Log::create().await;
    log.reaches_back().await;
    log.add(ALICE).await;
    let invalid = "`limit` must be at least 1";
    log.add(refused(BOT, "invalid_arguments", invalid)).await;
    let (code, text) = report(&log.scratch.url, CONFIG, &[], &[]).await;
    let (_, empty_since) = report(&log.scratch.url, CONFIG, &["--since", "0d"], &[]).await;
    log.drop().await;

    assert_eq!(code, 0, "{text}");
    for line in [
        "(14d; the log keeps 90 days)",
        "calls by tool and outcome (ms):",
        "run_query / success",
        "  1x invalid_arguments: `…` must be at least 1",
        "      1 caller(s); no next call",
        "callers:",
        "service:bot",
        "abandoned calls (no completion recorded):",
        "slowest calls that worked:",
        "run_query on prod/app",
        "grants nobody needed:",
        "  unused: group engineers, query_read on prod/* except app, billing \
         (permissions[0].grants[2])",
        "service accounts without a call:",
        "  service:idle-bot",
    ] {
        assert!(text.contains(line), "no {line:?} in:\n{text}");
    }
    assert!(empty_since.contains("whole days or hours"), "{empty_since}");
}

/// A role that may read `tables` and nothing else, in transactions that are all
/// read-only.
struct Reader {
    role: String,
    url: url::Url,
    owner: PgConnection,
}

impl Reader {
    async fn create(log: &Log, tables: &str) -> Self {
        let suffix = Uuid::new_v4().simple().to_string();
        let role = format!("report_ro_{suffix}");
        let mut owner = PgConnection::connect(&log.scratch.url).await.unwrap();
        let setup = format!(
            "CREATE ROLE {role} LOGIN PASSWORD '{suffix}'; \
             ALTER ROLE {role} SET default_transaction_read_only = on; \
             GRANT SELECT ON {tables} TO {role}"
        );
        owner.execute(sqlx::AssertSqlSafe(setup)).await.unwrap();
        let mut url = url::Url::parse(&log.scratch.url).unwrap();
        url.set_username(&role).unwrap();
        url.set_password(Some(&suffix)).unwrap();
        Self { role, url, owner }
    }

    async fn drop(mut self) {
        let drop = format!("DROP OWNED BY {0}; DROP ROLE {0}", self.role);
        self.owner.execute(sqlx::AssertSqlSafe(drop)).await.unwrap();
        self.owner.close().await.unwrap();
    }
}

/// The report needs `SELECT` on five tables and no more.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_role_that_may_only_read_can_run_it() {
    let log = Log::create().await;
    log.reaches_back().await;
    log.add(ALICE).await;
    let store = "permissions_users, permissions_databases, permissions_grants";
    let short = Reader::create(&log, &format!("audit_calls, {store}")).await;
    let (short_code, said) = report(short.url.as_str(), CONFIG, &["--json"], &[]).await;
    let password = short.url.password().unwrap().to_string();
    short.drop().await;
    let every = format!("audit_calls, audit_call_intents, {store}");
    let reader = Reader::create(&log, &every).await;
    let found = json_report(reader.url.as_str(), &[], &[]).await;
    reader.drop().await;
    log.drop().await;

    assert_eq!(found["callers"]["total"], 1);
    assert_eq!(found["grants"]["not_judged"], Value::Null);
    assert_eq!(short_code, 3, "{said}");
    assert!(
        said.contains("the role needs SELECT on audit_calls"),
        "{said}"
    );
    assert!(!said.contains(&password), "{said}");
}

/// A log that begins inside the window, or holds nothing, as after a restore,
/// proves no grant unused and no account silent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_log_that_does_not_cover_the_window_judges_no_grant() {
    let log = Log::create().await;
    let empty = json_report(&log.scratch.url, &[], &[]).await;
    log.add(ALICE).await;
    let young = json_report(&log.scratch.url, &[], &[]).await;
    let (_, text) = report(&log.scratch.url, CONFIG, &[], &[]).await;
    log.reaches_back().await;
    let covered = json_report(&log.scratch.url, &[], &[]).await;
    log.drop().await;

    for (found, reason) in [
        (&empty, "the audit log is empty"),
        (&young, "the audit log starts at "),
    ] {
        let grants = &found["grants"];
        let why = grants["not_judged"].as_str().unwrap();
        assert!(why.starts_with(reason), "{why}");
        assert_eq!(grants["unneeded"]["total"], 0);
        assert_eq!(grants["silent_service_accounts"], json!([]));
    }
    assert_eq!(young["calls"]["total"], 1, "the calls are still read");
    for line in [
        "note: the audit log starts at ",
        "  not judged: the audit log starts at ",
    ] {
        assert!(text.contains(line), "no {line:?} in:\n{text}");
    }
    assert_eq!(covered["grants"]["not_judged"], Value::Null);
}

/// Past the retention a missing call proves nothing, so no grant is called
/// unused.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_window_longer_than_the_retention_judges_no_grant() {
    let log = Log::create().await;
    log.reaches_back().await;
    log.add(ALICE).await;
    let env = [("AUDIT_RETENTION_DAYS", "7")];
    let found = json_report(&log.scratch.url, &[], &env).await;
    // Nor is the store asked for its grants: it may be out of reach.
    let mysql = format!("{CONFIG}permissions_store: {{ driver: mysql }}\n");
    let (unasked_code, unasked) = report(&log.scratch.url, &mysql, &[], &env).await;
    let covered = json_report(&log.scratch.url, &["--since", "7d"], &env).await;
    let (code, zero) = report(
        &log.scratch.url,
        CONFIG,
        &[],
        &[("AUDIT_RETENTION_DAYS", "0")],
    )
    .await;
    log.drop().await;

    let grants = &found["grants"];
    let why = grants["not_judged"].as_str().unwrap();
    assert!(why.contains("AUDIT_RETENTION_DAYS = 7"), "{why}");
    assert_eq!(
        grants["unneeded"],
        json!({ "total": 0, "cut": false, "items": [] })
    );
    assert_eq!(grants["silent_service_accounts"], json!([]));
    assert_eq!(found["callers"]["total"], 1, "the calls are still read");
    assert_eq!(covered["grants"]["not_judged"], Value::Null);
    assert_eq!(unasked_code, 0, "{unasked}");
    assert!(unasked.contains("  not judged: the window"), "{unasked}");
    assert_eq!(code, 1, "{zero}");
    assert!(zero.contains("AUDIT_RETENTION_DAYS"), "{zero}");
}

/// Groups are counted and cut in the database; the command sees the first of
/// them and the total.
#[tokio::test]
#[serial_test::parallel(world)]
async fn long_lists_are_cut_and_say_so() {
    let log = Log::create().await;
    log.pool
        .execute(
            "INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, server_name, \
               database_name, outcome, error_message, elapsed_ms) \
             SELECT gen_random_uuid(), 'r' || n, 'user-' || n, 'x', 'run_query', 'prod', 'app', \
               CASE WHEN n % 2 = 0 THEN 'abandoned' ELSE 'outcome-' || n % 150 END, 'message', n \
             FROM generate_series(1, 5000) n",
        )
        .await
        .unwrap();
    let found = json_report(&log.scratch.url, &[], &[]).await;
    let (_, text) = report(&log.scratch.url, CONFIG, &[], &[]).await;
    log.drop().await;

    for (list, shown, total) in [
        ("callers", 50, 5000),
        ("refusals", 50, 75),
        ("abandoned", 20, 2500),
    ] {
        let list = &found[list];
        let len = list["items"].as_array().unwrap().len();
        assert_eq!(
            (len, &list["total"], &list["cut"]),
            (shown, &json!(total), &json!(true))
        );
    }
    assert!(
        text.contains("  and 4950 more, not shown (5000 in all)"),
        "{text}"
    );
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_state_db_it_cannot_use_exits_3_without_its_url() {
    let scratch = ScratchDatabase::create().await;
    let (code, text) = report(&scratch.url, CONFIG, &[], &[]).await;
    scratch.drop_database().await;
    assert_eq!(code, 3, "{text}");
    assert!(text.contains("STATE_DB_URL"), "{text}");
    assert!(text.contains("the schema is not this build's"), "{text}");
    assert!(!text.contains("postgres://"), "{text}");
}

/// The same review over a MySQL store, which only the operator's tooling fills.
/// The state DB's role then needs the audit tables alone, and the store is
/// asked once, however many users it holds.
#[tokio::test]
#[serial_test::parallel(world)]
async fn grants_of_a_mysql_store_are_judged() {
    let log = Log::create().await;
    log.reaches_back().await;
    let mysql = mysql_pool().await;
    // First in the list, whatever other rows the shared store holds.
    let user_sub = format!("000-report-{}", Uuid::new_v4().simple());
    let repo = MysqlPermissionsRepo::new(mysql.clone());
    let [used, unused] = store_grants(&repo, &user_sub, &user_sub).await;
    let expired = store_unreadable_grant(&repo, &used).await;
    sqlx::query("UPDATE permissions_grants SET expires_at = UTC_TIMESTAMP(6) WHERE id = ?")
        .bind(expired.to_string())
        .execute(&mysql)
        .await
        .unwrap();
    let mut users = vec![used.user_id];
    for n in 0..20 {
        let sub = format!("{user_sub}-{n}");
        let user = repo.upsert_user(&sub, "a@example.com", &[]).await;
        users.push(user.unwrap().id);
    }
    sqlx::query(
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, server_name, \
           database_name, outcome) \
         VALUES (gen_random_uuid(), 'r', $1, 'x', 'sample_table', 'prod', 'app' || $1, 'success')",
    )
    .bind(&user_sub)
    .execute(&log.pool)
    .await
    .unwrap();
    let config = format!("{CONFIG}permissions_store: {{ driver: mysql }}\n");
    let reader = Reader::create(&log, "audit_calls, audit_call_intents").await;
    let (dsn, sent) = counted(&mysql_dsn()).await;
    let env = [("PERMISSIONS_DB_DSN", dsn.as_str())];
    let (code, text) = report(reader.url.as_str(), &config, &["--json"], &env).await;
    let (no_dsn_code, no_dsn) = report(&log.scratch.url, &config, &[], &[]).await;
    delete(&mysql, "permissions_grants", expired).await;
    for grant in [&used, &unused] {
        delete(&mysql, "permissions_grants", grant.id).await;
        if let GrantTarget::Specific { database_id } = grant.target {
            delete(&mysql, "permissions_databases", database_id).await;
        }
    }
    for user in &users {
        delete(&mysql, "permissions_users", *user).await;
    }
    reader.drop().await;
    log.drop().await;

    assert_eq!(code, 0, "{text}");
    assert!(text.contains(&unused.id.to_string()), "{text}");
    assert!(!text.contains(&used.id.to_string()), "{text}");
    assert_eq!(no_dsn_code, 1, "{no_dsn}");
    assert!(no_dsn.contains("requires PERMISSIONS_DB_DSN"), "{no_dsn}");
    let sent = sent.load(Ordering::Relaxed);
    assert!((1..users.len()).contains(&sent), "sent {sent} times");
}

/// `dsn` through a relay, and how many times its client has sent something.
async fn counted(dsn: &str) -> (String, Arc<AtomicUsize>) {
    let mut dsn = url::Url::parse(dsn).unwrap();
    let store = (
        dsn.host_str().unwrap().to_string(),
        dsn.port().unwrap_or(3306),
    );
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    dsn.set_host(Some("127.0.0.1")).unwrap();
    dsn.set_port(Some(relay.local_addr().unwrap().port()))
        .unwrap();
    let sent = Arc::new(AtomicUsize::new(0));
    let count = sent.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = relay.accept().await {
            let server = TcpStream::connect(store.clone()).await.unwrap();
            let (mut from_client, mut to_client) = client.into_split();
            let (mut from_server, mut to_server) = server.into_split();
            tokio::spawn(async move { tokio::io::copy(&mut from_server, &mut to_client).await });
            let count = count.clone();
            tokio::spawn(async move {
                let mut bytes = [0; 8192];
                while let Ok(n @ 1..) = from_client.read(&mut bytes).await {
                    count.fetch_add(1, Ordering::Relaxed);
                    to_server.write_all(&bytes[..n]).await.unwrap();
                }
            });
        }
    });
    (dsn.into(), sent)
}

async fn delete(pool: &MySqlPool, table: &str, id: Uuid) {
    let sql = format!("DELETE FROM {table} WHERE id = ?");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id.to_string())
        .execute(pool)
        .await
        .expect("cleanup");
}
