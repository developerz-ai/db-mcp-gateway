//! What a refused statement is told about the catalog, against `target-db`
//! (`bin/dev up`): for each mistake agents repeat, the answer that makes the
//! next call right — from the tables the statement reads, as the read role
//! sees them, and never a value from a row.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::postgres::{PgPool, PgPoolOptions};
use uuid::Uuid;

use db_mcp_gateway::exec::{
    Access, DbAdapter, DbRejection, ExecError, ExecQuery, ExplainQuery, GuardedSql, PgAdapter,
    QueryParam,
};

use crate::common::audit::latest_audit;
use crate::common::gateway::spawn_logged_in;
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
use crate::common::pg_target::{READ_ROLE, config_yaml, owner_url, writable_adapter};

/// How long a statement is sent again before the answer it gets is taken as
/// the answer: the lookup gives up after 500 ms, which a busy box can need.
const PATIENCE: Duration = Duration::from_secs(20);

/// `orders` and `users` in a schema of their own, one of whose columns the
/// read role may not see.
struct Shop {
    owner: PgPool,
    schema: String,
    adapter: PgAdapter,
}

impl Shop {
    async fn open() -> Self {
        let adapter = writable_adapter().await;
        let owner = PgPoolOptions::new()
            .max_connections(1)
            .connect(&owner_url())
            .await
            .expect("target-db reachable; run `bin/dev up`");
        let schema = format!("shop{}", &Uuid::new_v4().simple().to_string()[..8]);
        let shop = Self {
            owner,
            schema,
            adapter,
        };
        shop.exec(
            "CREATE SCHEMA $s; \
             CREATE TYPE $s.order_status AS ENUM ('new', 'paid', 'shipped'); \
             CREATE TABLE $s.orders (id bigint, user_id uuid, total float8, \
               status $s.order_status, created_at date, \"shipTo\" text, margin_secret int); \
             CREATE TABLE $s.users (id uuid, email text, created_at date); \
             INSERT INTO $s.users VALUES (gen_random_uuid(), 'row-data@example.com', now()); \
             GRANT USAGE ON SCHEMA $s TO $r; GRANT SELECT ON $s.users TO $r; \
             GRANT SELECT (id, user_id, total, status, created_at, \"shipTo\") ON $s.orders TO $r",
        )
        .await;
        shop
    }

    fn sql(&self, template: &str) -> String {
        template
            .replace("$s", &self.schema)
            .replace("$r", READ_ROLE)
    }

    async fn exec(&self, template: &str) {
        let sql = self.sql(template);
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.clone()))
            .execute(&self.owner)
            .await
            .unwrap_or_else(|err| panic!("{sql}: {err}"));
    }

    /// The refusal of a statement, sent until it is `wanted`.
    async fn refused(
        &self,
        template: &str,
        params: &[QueryParam],
        access: Access,
        wanted: impl Fn(&Told) -> bool,
    ) -> Told {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let told = self.refused_once(template, params, access).await;
            if wanted(&told) || Instant::now() >= deadline {
                return told;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn refused_once(&self, template: &str, params: &[QueryParam], access: Access) -> Told {
        let sql = self.sql(template);
        let query = ExecQuery {
            sql: &sql,
            binds: &[],
            statement_timeout_ms: None,
            row_limit: 10,
            access,
            dry_run: true,
            request_id: Uuid::new_v4(),
        };
        match self.adapter.execute_with_params(query, params).await {
            Err(ExecError::Rejected(rejection)) => Told::of(&rejection, &self.schema),
            other => panic!("{sql}: expected a refusal, got {other:?}"),
        }
    }

    async fn read(&self, template: &str, wanted: impl Fn(&Told) -> bool) -> Told {
        self.refused(template, &[], Access::ReadOnly, wanted).await
    }

    async fn close(self) {
        self.exec("DROP SCHEMA $s CASCADE").await;
    }
}

/// A rejection as the caller reads it, the schema's random name made `s`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Told {
    message: String,
    near: Vec<String>,
    hint: String,
}

impl Told {
    fn of(rejection: &DbRejection, schema: &str) -> Self {
        let plain = |text: &str| text.replace(schema, "s");
        Self {
            message: plain(&rejection.to_string()),
            near: rejection.near_misses().iter().map(|n| plain(n)).collect(),
            hint: plain(rejection.hint().unwrap_or_default()),
        }
    }

    fn everything(&self) -> String {
        format!("{} {:?} {}", self.message, self.near, self.hint)
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn an_unknown_column_is_answered_from_the_tables_of_the_statement() {
    let shop = Shop::open().await;
    let orders = "id, user_id, total, status, created_at, \"shipTo\"";
    let mut told = Vec::new();
    for (sql, near, hint) in [
        // A guess near a real name; one near none; both name the table's own.
        (
            "SELECT created_on FROM $s.orders",
            vec!["created_at"],
            format!("orders has {orders}"),
        ),
        (
            "SELECT o.price FROM $s.orders AS o",
            vec![],
            format!("o has {orders}"),
        ),
        // On the other table of a join, by its alias there.
        (
            "SELECT o.email FROM $s.orders o JOIN $s.users u ON u.id = o.user_id",
            vec!["u.email"],
            String::new(),
        ),
        // Written without the quotes its capitals need.
        (
            "SELECT shipTo FROM $s.orders",
            vec!["\"shipTo\""],
            "an unquoted name is read in lower case: write \"shipTo\"".to_owned(),
        ),
        // A string in double quotes.
        (
            "SELECT id FROM $s.users WHERE email = \"bob\"",
            vec![],
            "double quotes name a column; a string is written in single quotes; \
             users has id, email, created_at"
                .to_owned(),
        ),
        // A column its CTE does not return.
        (
            "WITH r AS (SELECT id FROM $s.orders) SELECT r.total FROM r",
            vec!["orders.total"],
            "r is a CTE, subquery or function: it has only the columns that returns".to_owned(),
        ),
        // An output name where only columns can stand.
        (
            "SELECT count(*) AS n FROM $s.users HAVING n > 1",
            vec![],
            "n is an output name, which WHERE and HAVING cannot use: repeat its expression \
             there, or filter in an outer SELECT; users has id, email, created_at"
                .to_owned(),
        ),
    ] {
        let answer = shop
            .read(sql, |told| told.near == near && told.hint == hint)
            .await;
        told.push((sql, answer, near, hint));
    }
    // The write tier's refusal is answered as the read role sees it, too.
    let written = shop
        .refused(
            "UPDATE $s.orders SET margin = 1",
            &[],
            Access::ReadWrite,
            |told| !told.hint.is_empty(),
        )
        .await;
    shop.close().await;
    for (sql, told, near, hint) in told {
        assert!(told.message.starts_with("42703 "), "{sql}: {told:?}");
        assert_eq!(told.near, near, "{sql}");
        assert_eq!(told.hint, hint, "{sql}");
    }
    assert_eq!(written.hint, format!("orders has {orders}"));
    assert!(
        !written.everything().contains("margin_secret"),
        "{written:?}"
    );
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn names_that_need_a_table_get_the_tables_of_the_statement() {
    let shop = Shop::open().await;
    let from = "FROM $s.orders o JOIN $s.users u ON u.id = o.user_id";
    let named = |told: &Told| !told.near.is_empty();
    let ambiguous = shop.read(&format!("SELECT created_at {from}"), named).await;
    let missing = shop
        .read(&format!("SELECT orders.id {from}"), |_| true)
        .await;
    let relation = shop.read("SELECT * FROM $s.user", named).await;
    shop.close().await;

    assert_eq!(ambiguous.near, ["o.created_at", "u.created_at"]);
    // Not "relation does not exist": there is one, under another name.
    assert_eq!(
        missing.message,
        "42P01 missing FROM-clause entry for the table of: orders.id"
    );
    assert!(missing.hint.ends_with("FROM names: o, u"), "{missing:?}");
    assert_eq!(relation.near.first(), Some(&"s.users".to_owned()));
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn a_type_mistake_is_answered_with_the_types() {
    let shop = Shop::open().await;
    // The server's own hint comes back whether or not the lookup did.
    let typed = |told: &Told| told.hint.contains(" is ") || told.hint.contains(" takes ");
    let rounded = shop
        .read("SELECT round(o.total, 2) FROM $s.orders o", typed)
        .await;
    let text = [QueryParam::Text("0b9c".to_owned())];
    let bound = shop
        .refused(
            "SELECT id FROM $s.orders WHERE user_id = $1",
            &text,
            Access::ReadOnly,
            |told| told.hint.contains("user_id is"),
        )
        .await;
    let label = "SELECT id FROM $s.orders WHERE status IN ('new', 'done')";
    let label = shop.read(label, typed).await;
    let number = "SELECT id FROM $s.orders WHERE id = 'abc'";
    let number = shop.read(number, typed).await;
    let aggregate = "SELECT id FROM $s.orders WHERE count(*) > 1 GROUP BY id";
    let aggregate = shop.read(aggregate, |_| true).await;
    shop.close().await;

    assert!(
        rounded.message.ends_with("does not exist: round"),
        "{rounded:?}"
    );
    assert!(
        rounded.near.contains(&"round(numeric,integer)".to_owned()),
        "{rounded:?}"
    );
    assert!(
        rounded.hint.ends_with("o.total is double precision"),
        "{rounded:?}"
    );
    assert_eq!(
        bound.message,
        "42883 operator does not exist for these types: ="
    );
    assert!(bound.hint.contains("user_id is uuid"), "{bound:?}");
    assert!(bound.hint.ends_with("as in $1::uuid"), "{bound:?}");
    assert_eq!(label.message, "22P02 not a value of the enum type");
    assert_eq!(label.hint, "status takes 'new', 'paid', 'shipped'");
    assert_eq!(number.message, "22P02 invalid input syntax for an integer");
    assert_eq!(number.hint, "id is bigint");
    assert!(aggregate.message.contains("HAVING"), "{aggregate:?}");
}

/// Nothing told, for any mistake here, names the column the read role holds
/// no privilege on, or holds a value of a row.
#[tokio::test]
#[serial_test::parallel(world)]
async fn no_answer_names_a_hidden_column_or_a_value() {
    let shop = Shop::open().await;
    let mut told = Vec::new();
    for (sql, looked_up) in [
        ("SELECT margin_secrt FROM $s.orders", "orders has id"),
        ("SELECT o.margin FROM $s.orders o", "o has id"),
        ("SELECT secret FROM $s.orders o, $s.users u", "u has id"),
        // The type of the hidden column is not told either.
        ("SELECT id FROM $s.orders WHERE margin_secret = 'x'", ""),
        ("SELECT round(margin_secret, 'x') FROM $s.orders", ""),
        ("SELECT email::int FROM $s.users", ""),
        ("SELECT email::regclass FROM $s.users", ""),
    ] {
        let answer = shop.read(sql, |told| told.hint.contains(looked_up)).await;
        told.push((sql, answer, looked_up));
    }
    shop.close().await;
    for (sql, answer, looked_up) in told {
        assert!(answer.hint.contains(looked_up), "{sql}: {answer:?}");
        let said = answer.near.join(" ") + &answer.hint;
        assert!(!said.contains("margin_secret"), "{sql}: {answer:?}");
        assert!(
            !answer.everything().contains("row-data"),
            "{sql}: {answer:?}"
        );
    }
}

/// `explain` refuses for the same reasons, and is answered the same.
#[tokio::test]
#[serial_test::parallel(world)]
async fn explain_is_answered_as_the_statement_would_be() {
    let shop = Shop::open().await;
    let sql = shop.sql("SELECT o.email FROM $s.orders o JOIN $s.users u ON true");
    let deadline = Instant::now() + PATIENCE;
    let rejection = loop {
        let explained = shop
            .adapter
            .explain(ExplainQuery {
                sql: GuardedSql::parse(&sql, Access::ReadOnly).expect("guarded"),
                analyze: false,
                statement_timeout_ms: None,
                request_id: Uuid::new_v4(),
            })
            .await;
        let Err(ExecError::Rejected(rejection)) = explained else {
            panic!("expected a refusal, got {explained:?}");
        };
        if !rejection.near_misses().is_empty() || Instant::now() >= deadline {
            break rejection;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    shop.close().await;
    assert_eq!(rejection.near_misses(), ["u.email"]);
    assert_eq!(rejection.position(), Some(8));
}

const YAML: &str = r#"
servers:
  - name: target
    kind: postgres
    description: E2E target DB
    host: localhost
    port: __TARGET_PORT__
    tls: insecure
    databases:
      - { name: app, role: dbmcp_test_ro, password: ro-dev-only }

permissions:
  - group: engineers
    grants:
      - { server: target, database: app, action: query_read }
"#;

/// Over HTTP the advice is the error body's `db_hint`; the audit row keeps
/// the refusal alone.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_agent_reads_the_advice_and_the_audit_row_the_refusal() {
    let shop = Shop::open().await;
    let gateway = spawn_logged_in(
        &config_yaml(YAML),
        MockUser {
            sub: format!("advice-{}", Uuid::new_v4().simple()),
            email: "advice-e2e@example.com".to_string(),
            groups: vec!["engineers".to_string()],
        },
    )
    .await;
    let sql = shop.sql("SELECT o.price FROM $s.orders AS o");
    let arguments = json!({ "server": "target", "database": "app", "sql": sql });
    let deadline = Instant::now() + PATIENCE;
    let body = loop {
        let response = call_tool(&gateway, "run_query", arguments.clone()).await;
        let text = response["result"]["content"][0]["text"].as_str();
        let body: Value = serde_json::from_str(text.expect("tool error text")).expect("JSON body");
        if body["db_hint"].is_string() || Instant::now() >= deadline {
            break body;
        }
    };
    let row = latest_audit(&gateway.state_db, &gateway.user_sub, "run_query", &sql).await;
    shop.close().await;
    assert_eq!(body["code"], "undefined_object", "{body}");
    assert_eq!(
        body["db_hint"], "o has id, user_id, total, status, created_at, \"shipTo\"",
        "{body}"
    );
    assert_eq!(row.outcome, "undefined_object");
    let kept = row.error_message.expect("a message");
    assert_eq!(kept, "42703 column does not exist: o.price");
}
