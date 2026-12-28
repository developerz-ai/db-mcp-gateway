//! `report` against a state DB of its own, seeded row by row: each section of
//! the JSON, the text form, a role that may only read, and the window the log
//! does not reach back to. The command is run as an operator runs it.

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::process::Command;

use crate::audit_state_support::ScratchDatabase;
use crate::common::env::{mysql_dsn, mysql_pool};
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
        .bind(json!(call.groups))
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
        let request_id = self.add(refused(ALICE, "syntax_error", "")).await;
        sqlx::query("UPDATE audit_calls SET error_message = $2 WHERE request_id = $1")
            .bind(request_id)
            .bind(message)
            .execute(&self.pool)
            .await
            .expect("seed its message");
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
    let too_old = 15 * 24 * 60;
    log.add(Call {
        minutes_ago: too_old,
        user_sub: "carol",
        ..ALICE
    })
    .await;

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
    let repo = PgPermissionsRepo::new(log.pool.clone());
    let [used, unused] = store_grants(&repo, "alice", "").await;
    // Covered by the first `engineers` grant and by the store's one on `app`.
    log.add(ALICE).await;
    // A refused call needs no grant.
    log.add(Call {
        database: "billing",
        ..refused(ALICE, "syntax_error", "42601 syntax error")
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
    let listed = |found: &Value| -> Vec<(String, Value)> {
        let items = found["grants"]["unneeded"]["items"].as_array().unwrap();
        let entry = |item: &Value| item["grant"].as_str().unwrap().to_string();
        let pairs = items
            .iter()
            .map(|item| (entry(item), item["used_for"].clone()));
        pairs.collect()
    };
    let nobody = [
        ("permissions[0].grants[1]".to_string(), Value::Null),
        ("permissions[0].grants[2]".to_string(), Value::Null),
        (unused.id.to_string(), Value::Null),
    ];
    let only_read = ("permissions[1].grants[0]".to_string(), json!("query_read"));
    assert_eq!(listed(&found), [&nobody[..], &[only_read]].concat());
    assert_eq!(listed(&after_a_write), nobody);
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
    log.add(ALICE).await;
    let invalid = "`limit` must be at least 1";
    log.add(refused(BOT, "invalid_arguments", invalid)).await;
    let (code, text) = report(&log.scratch.url, CONFIG, &[], &[]).await;
    let (_, empty_since) = report(&log.scratch.url, CONFIG, &["--since", "0d"], &[]).await;
    log.drop().await;

    assert_eq!(code, 0, "{text}");
    for line in [
        "(14d; the log keeps 90 days)",
        "note: the audit log starts at ",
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

/// The report needs `SELECT` on five tables and no more, in a role whose every
/// transaction is read-only.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_role_that_may_only_read_can_run_it() {
    let log = Log::create().await;
    log.add(ALICE).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let role = format!("report_ro_{suffix}");
    let mut owner = PgConnection::connect(&log.scratch.url).await.unwrap();
    let setup = format!(
        "CREATE ROLE {role} LOGIN PASSWORD '{suffix}'; \
         ALTER ROLE {role} SET default_transaction_read_only = on; \
         GRANT SELECT ON audit_calls, permissions_users, permissions_databases, \
           permissions_grants TO {role}"
    );
    owner.execute(sqlx::AssertSqlSafe(setup)).await.unwrap();
    let mut url = url::Url::parse(&log.scratch.url).unwrap();
    url.set_username(&role).unwrap();
    url.set_password(Some(&suffix)).unwrap();

    let (short_code, short) = report(url.as_str(), CONFIG, &["--json"], &[]).await;
    let rest = format!("GRANT SELECT ON audit_call_intents TO {role}");
    owner.execute(sqlx::AssertSqlSafe(rest)).await.unwrap();
    let found = json_report(url.as_str(), &[], &[]).await;
    let drop = format!("DROP OWNED BY {role}; DROP ROLE {role}");
    owner.execute(sqlx::AssertSqlSafe(drop)).await.unwrap();
    owner.close().await.unwrap();
    log.drop().await;

    assert_eq!(found["callers"]["total"], 1);
    assert_eq!(short_code, 3, "{short}");
    assert!(
        short.contains("the role needs SELECT on audit_calls"),
        "{short}"
    );
    assert!(!short.contains(&suffix), "{short}");
}

/// Past the retention a missing call proves nothing, so no grant is called
/// unused.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_window_longer_than_the_retention_judges_no_grant() {
    let log = Log::create().await;
    log.add(ALICE).await;
    let env = [("AUDIT_RETENTION_DAYS", "7")];
    let found = json_report(&log.scratch.url, &[], &env).await;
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
#[tokio::test]
#[serial_test::parallel(world)]
async fn grants_of_a_mysql_store_are_judged() {
    let log = Log::create().await;
    let mysql = mysql_pool().await;
    // First in the list, whatever other rows the shared store holds.
    let user_sub = format!("000-report-{}", Uuid::new_v4().simple());
    let repo = MysqlPermissionsRepo::new(mysql.clone());
    let [used, unused] = store_grants(&repo, &user_sub, &user_sub).await;
    sqlx::query(
        "INSERT INTO audit_calls (id, request_id, user_sub, user_email, tool, server_name, \
           database_name, outcome) \
         VALUES (gen_random_uuid(), 'r', $1, 'x', 'run_query', 'prod', 'app' || $1, 'success')",
    )
    .bind(&user_sub)
    .execute(&log.pool)
    .await
    .unwrap();
    let config = format!("{CONFIG}permissions_store: {{ driver: mysql }}\n");
    let dsn = mysql_dsn();
    let env = [("PERMISSIONS_DB_DSN", dsn.as_str())];
    let (code, text) = report(&log.scratch.url, &config, &["--json"], &env).await;
    let (no_dsn_code, no_dsn) = report(&log.scratch.url, &config, &[], &[]).await;
    for grant in [&used, &unused] {
        delete(&mysql, "permissions_grants", grant.id).await;
        if let GrantTarget::Specific { database_id } = grant.target {
            delete(&mysql, "permissions_databases", database_id).await;
        }
    }
    delete(&mysql, "permissions_users", used.user_id).await;
    log.drop().await;

    assert_eq!(code, 0, "{text}");
    assert!(text.contains(&unused.id.to_string()), "{text}");
    assert!(!text.contains(&used.id.to_string()), "{text}");
    assert_eq!(no_dsn_code, 1, "{no_dsn}");
    assert!(no_dsn.contains("requires PERMISSIONS_DB_DSN"), "{no_dsn}");
}

async fn delete(pool: &MySqlPool, table: &str, id: Uuid) {
    let sql = format!("DELETE FROM {table} WHERE id = ?");
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(id.to_string())
        .execute(pool)
        .await
        .expect("cleanup");
}
