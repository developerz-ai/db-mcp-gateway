//! `kind: redis` through the real MCP surface: a gateway booted on YAML,
//! mock-OIDC login, `tools/call` over HTTP — against Redis AND Dragonfly.
//! Every call asserts its audit row (`db_type: redis`, the argv as `sql`).

use crate::common::audit::latest_audit;
use crate::common::cleanup::delete_audit_calls;
use crate::common::gateway::{LoggedInGateway, spawn_logged_in};
use crate::common::idp::MockUser;
use crate::common::redis_target::{
    DB_INDEX, Flavor, READ_PASSWORD, READ_USER, admin, admin_cmd, delete_keys, ensure_read_user,
    unique_key,
};
use serde_json::{Value, json};

fn yaml() -> String {
    let servers: String = Flavor::ALL
        .iter()
        .map(|flavor| {
            format!(
                "  - name: {name}\n    kind: redis\n    host: localhost\n    port: {port}\n    \
                 tls: insecure\n    databases:\n      - name: \"{DB_INDEX}\"\n        \
                 role: {READ_USER}\n        password: {READ_PASSWORD}\n",
                name = flavor.name(),
                port = flavor.port(),
            )
        })
        .collect();
    format!(
        "servers:\n{servers}\npermissions:\n  - group: cache-readers\n    grants:\n      \
         - {{ server: \"*\", database: \"*\", action: query_read }}\n      \
         - {{ server: \"*\", database: \"*\", action: schema_read }}\n"
    )
}

struct Fixture {
    gw: LoggedInGateway,
}

impl Fixture {
    async fn new() -> Self {
        for flavor in Flavor::ALL {
            ensure_read_user(flavor).await;
        }
        let user = MockUser {
            sub: format!("redis-e2e-{}", uuid::Uuid::new_v4().simple()),
            email: "redis-e2e@example.com".into(),
            groups: vec!["cache-readers".into()],
        };
        Self {
            gw: spawn_logged_in(&yaml(), user).await,
        }
    }

    async fn call(&self, tool: &str, arguments: Value) -> Value {
        reqwest::Client::new()
            .post(format!("{}/mcp", self.gw.url))
            .bearer_auth(&self.gw.bearer)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": arguments }
            }))
            .send()
            .await
            .expect("gateway reachable")
            .json()
            .await
            .expect("JSON-RPC body")
    }

    async fn latest(&self, tool: &str, label: &str) -> db_mcp_gateway::audit::AuditRow {
        latest_audit(&self.gw.state_db, &self.gw.user_sub, tool, label).await
    }

    async fn finish(self) {
        delete_audit_calls(&self.gw.state_db, &self.gw.user_sub).await;
    }
}

fn tool_payload(response: &Value) -> Value {
    let text = response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("text content: {response}"));
    serde_json::from_str(text).expect("payload is JSON")
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn run_query_reads_a_hash_and_audits_it_as_redis() {
    let f = Fixture::new().await;
    for flavor in Flavor::ALL {
        let mut side = admin(flavor).await;
        let h = unique_key("e2e");
        admin_cmd(&mut side, &["HSET", &h, "plan", "pro"]).await;
        let argv = format!(r#"["HGETALL","{h}"]"#);
        let resp = f
            .call(
                "run_query",
                json!({ "server": flavor.name(), "database": DB_INDEX, "sql": argv }),
            )
            .await;
        delete_keys(&mut side, &[&h]).await;

        assert_ne!(resp["result"]["isError"], true, "{resp}");
        let payload = tool_payload(&resp);
        assert_eq!(payload["columns"], json!(["field", "value"]), "{resp}");
        assert_eq!(payload["rows"], json!([["plan", "pro"]]), "{resp}");
        assert_eq!(payload["truncated"], false);

        let row = f.latest("run_query", "redis run_query").await;
        assert_eq!(row.outcome, "success", "{}", flavor.name());
        assert_eq!(row.db_type.as_deref(), Some("redis"));
        assert_eq!(row.server.as_deref(), Some(flavor.name()));
        assert_eq!(row.database.as_deref(), Some(DB_INDEX));
        assert_eq!(row.sql.as_deref(), Some(argv.as_str()));
        assert_eq!(row.row_count, Some(1));
    }
    f.finish().await;
}

/// A write is refused at the tool edge (`forbidden_sql`), audited, and
/// never reaches the server.
#[tokio::test]
#[serial_test::parallel(world)]
async fn run_query_refuses_a_write_and_audits_forbidden_sql() {
    let f = Fixture::new().await;
    for flavor in Flavor::ALL {
        let k = unique_key("e2e-set");
        let argv = format!(r#"["set","{k}","v"]"#);
        let resp = f
            .call(
                "run_query",
                json!({ "server": flavor.name(), "database": DB_INDEX, "sql": argv }),
            )
            .await;
        assert_eq!(resp["result"]["isError"], true, "{resp}");
        assert_eq!(tool_payload(&resp)["code"], "forbidden_sql", "{resp}");

        let row = f.latest("run_query", "redis SET").await;
        assert_eq!(row.outcome, "forbidden_sql", "{}", flavor.name());
        assert_eq!(row.db_type.as_deref(), Some("redis"));
        let mut side = admin(flavor).await;
        assert_eq!(
            admin_cmd(&mut side, &["EXISTS", &k]).await,
            redis::Value::Int(0)
        );
    }
    f.finish().await;
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn run_query_answers_a_malformed_argv_with_invalid_arguments() {
    let f = Fixture::new().await;
    let resp = f
        .call(
            "run_query",
            json!({ "server": "redis", "database": DB_INDEX, "sql": "GET some:key" }),
        )
        .await;
    assert_eq!(resp["error"]["code"], -32602, "{resp}");
    let row = f.latest("run_query", "redis malformed").await;
    assert_eq!(row.outcome, "invalid_arguments");
    f.finish().await;
}

/// Every per-database tool but `run_query` has no Redis meaning: a stable,
/// audited `unsupported_backend` — `cancel_query` included, answered before
/// its ownership lookup (an unknown request_id would otherwise be
/// `forbidden`).
#[tokio::test]
#[serial_test::parallel(world)]
async fn every_other_per_database_tool_is_unsupported_backend() {
    let f = Fixture::new().await;
    for flavor in Flavor::ALL {
        let (server, database) = (flavor.name(), DB_INDEX);
        let unknown_request = uuid::Uuid::new_v4().to_string();
        for (tool, arguments) in [
            (
                "describe_schema",
                json!({ "server": server, "database": database }),
            ),
            (
                "explain",
                json!({ "server": server, "database": database, "sql": r#"["GET","k"]"# }),
            ),
            (
                "sample_table",
                json!({ "server": server, "database": database, "table": "anything" }),
            ),
            (
                "table_stats",
                json!({ "server": server, "database": database }),
            ),
            (
                "db_activity",
                json!({ "server": server, "database": database }),
            ),
            (
                "cancel_query",
                json!({ "server": server, "database": database, "request_id": unknown_request }),
            ),
        ] {
            let resp = f.call(tool, arguments).await;
            assert_eq!(resp["result"]["isError"], true, "{tool}: {resp}");
            assert_eq!(
                tool_payload(&resp)["code"],
                "unsupported_backend",
                "{tool} on {server}: {resp}"
            );
            let row = f.latest(tool, tool).await;
            assert_eq!(row.outcome, "unsupported_backend", "{tool} on {server}");
            assert_eq!(row.db_type.as_deref(), Some("redis"), "{tool} on {server}");
        }
    }
    f.finish().await;
}

/// `max_bytes` cuts a page after its cursor was chosen: the cursor is
/// withheld, and doing what the hint says finds every member. So it is with
/// room for many rows, for one of two, and for none at all.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_scan_page_cut_by_max_bytes_gives_no_cursor_past_the_cut() {
    let f = Fixture::new().await;
    let cases = [(300, 100, 3_000), (2, 40, 64), (2, 40, 2)];
    for (flavor, (size, length, max_bytes)) in Flavor::ALL
        .into_iter()
        .flat_map(|flavor| cases.map(|case| (flavor, case)))
    {
        let mut side = admin(flavor).await;
        let set = unique_key("bytecap");
        let members: Vec<String> = (0..size).map(|i| format!("{i:x<length$}")).collect();
        let mut argv = vec!["SADD", &set];
        argv.extend(members.iter().map(String::as_str));
        admin_cmd(&mut side, &argv).await;

        let (mut seen, mut cursor, mut limit) = (Vec::new(), "0".to_string(), 1_000_usize);
        let (mut cuts, mut room) = (0, max_bytes);
        loop {
            let sql = json!(["SSCAN", set, cursor]).to_string();
            let body = f
                .call(
                    "run_query",
                    json!({
                        "server": flavor.name(), "database": DB_INDEX, "sql": sql,
                        "limit": limit, "max_bytes": room
                    }),
                )
                .await;
            let page = tool_payload(&body);
            let rows = page["rows"].as_array().expect("rows");
            if page["truncated"] == true {
                cuts += 1;
                assert!(cuts < 50, "{}: never fits", flavor.name());
                assert!(rows.iter().all(|row| row[0].is_null()), "{page}");
                let hint = page["hint"].as_str().expect("hint");
                assert!(hint.contains("send the cursor you sent again"), "{hint}");
                if rows.is_empty() {
                    assert!(hint.contains("a larger `max_bytes`"), "{hint}");
                    room *= 2;
                } else {
                    assert!(hint.contains(&format!("`limit` {}", rows.len())), "{hint}");
                    limit = rows.len();
                }
                continue;
            }
            seen.extend(
                rows.iter()
                    .filter_map(|row| row[1].as_str())
                    .map(str::to_owned),
            );
            cursor = rows[0][0].as_str().expect("a cursor").to_owned();
            if cursor == "0" {
                break;
            }
        }
        let audit = f.latest("run_query", flavor.name()).await;
        delete_keys(&mut side, &[&set]).await;

        let name = flavor.name();
        assert_eq!(audit.outcome, "success");
        assert!(cuts > 0, "{name}: nothing was cut to {max_bytes} bytes");
        seen.sort();
        seen.dedup();
        let mut members = members;
        members.sort();
        assert_eq!(seen, members, "{name}: {max_bytes} bytes");
    }
    f.finish().await;
}

/// A `max_cell_bytes` shorter than the cursor cuts cells, not the scan: the
/// cursor comes whole and leads to the end.
#[tokio::test]
#[serial_test::parallel(world)]
async fn max_cell_bytes_does_not_stop_a_scan() {
    let f = Fixture::new().await;
    for flavor in Flavor::ALL {
        let name = flavor.name();
        let mut side = admin(flavor).await;
        let set = unique_key("cellcap");
        // Five bytes each as JSON: none is cut.
        let members: Vec<String> = (0..60).map(|i| format!("m{i:02}")).collect();
        let mut argv = vec!["SADD", &set];
        argv.extend(members.iter().map(String::as_str));
        admin_cmd(&mut side, &argv).await;

        let (mut seen, mut cursor, mut longest) = (Vec::new(), "0".to_string(), 0);
        for call in 0.. {
            assert!(call < 200, "{name}: the scan never ends");
            let sql = json!(["SSCAN", set, cursor]).to_string();
            let arguments = json!({
                "server": name, "database": DB_INDEX, "sql": sql, "limit": 7, "max_cell_bytes": 5
            });
            let page = tool_payload(&f.call("run_query", arguments).await);
            for row in page["rows"].as_array().expect("rows") {
                seen.extend(row[1].as_str().map(str::to_owned));
            }
            cursor = page["rows"][0][0]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: no cursor in {page}"))
                .to_owned();
            longest = longest.max(cursor.len());
            if cursor == "0" {
                break;
            }
        }
        let audit = f.latest("run_query", name).await;
        delete_keys(&mut side, &[&set]).await;

        assert_eq!(audit.outcome, "success");
        assert!(longest > 5, "{name}: no cursor was longer than the cap");
        seen.sort();
        seen.dedup();
        assert_eq!(seen, members, "{name}");
    }
    f.finish().await;
}
