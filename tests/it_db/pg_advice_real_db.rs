//! What a refused statement is told about the catalog, against `target-db`
//! (`bin/dev up`): for each mistake agents repeat, the answer that makes the
//! next call right — from the tables that can be named there, as the read role
//! sees them, and never a value from a row.

use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sqlx::postgres::{PgPool, PgPoolOptions};
use uuid::Uuid;

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::Database;
use db_mcp_gateway::exec::{
    Access, DbAdapter, DbRejection, ExecError, ExecQuery, ExplainQuery, GuardedSql, PgAdapter,
    PoolSizing, QueryParam,
};

use crate::common::audit::latest_audit;
use crate::common::gateway::spawn_logged_in;
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
use crate::common::pg_target::{
    READ_ROLE, TARGET_DB, config_yaml, is_yugabyte, owner_url, server, writable_adapter,
    writable_database,
};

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

    /// The rows of a read, each as one line.
    async fn rows(&self, template: &str, params: &[QueryParam]) -> Vec<String> {
        let sql = self.sql(template);
        let query = ExecQuery {
            sql: &sql,
            binds: &[],
            statement_timeout_ms: None,
            row_limit: 10,
            access: Access::ReadOnly,
            dry_run: false,
            request_id: Uuid::new_v4(),
        };
        let read = self.adapter.execute_with_params(query, params).await;
        let read = read.unwrap_or_else(|err| panic!("{sql}: {err:?}"));
        let line = |row: &Vec<Value>| {
            let cells = row.iter().map(|cell| match cell {
                Value::String(text) => text.clone(),
                other => other.to_string(),
            });
            cells.collect::<Vec<_>>().join("|")
        };
        read.rows.iter().map(line).collect()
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
            vec![],
            "r is a CTE, subquery or function: it has only the columns that returns".to_owned(),
        ),
        // One the CTE itself mistypes, of the table of its name.
        (
            "WITH users AS (SELECT emial FROM $s.users) SELECT * FROM users",
            vec!["email"],
            String::new(),
        ),
        // To the server the comment ends there.
        (
            "SELECT emial -- note\rFROM $s.users",
            vec!["email"],
            String::new(),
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
    let cte = "WITH zzrecent AS (SELECT id FROM $s.users) SELECT * FROM zzrecnt";
    let cte = shop.read(cte, named).await;
    shop.exec("CREATE TABLE $s.\"order\" (id int); GRANT SELECT ON $s.\"order\" TO $r")
        .await;
    let reserved = "SELECT * FROM $s.\"order\" WHERE ordder.id = 1";
    let reserved = shop.read(reserved, named).await;
    shop.close().await;

    assert_eq!(ambiguous.near, ["o.created_at", "u.created_at"]);
    // Not "relation does not exist": there is one, under another name.
    assert_eq!(
        missing.message,
        "42P01 missing FROM-clause entry for the table of: orders.id"
    );
    assert!(missing.hint.ends_with("FROM names: o, u"), "{missing:?}");
    assert_eq!(relation.near.first(), Some(&"s.users".to_owned()));
    assert_eq!(cte.near.first(), Some(&"zzrecent".to_owned()));
    // As it stands in the statement: bare it would not parse.
    assert_eq!(reserved.near, ["\"order\""], "{reserved:?}");
}

/// A procedure is nothing a SELECT can call, so it is no reason to say that
/// there is a function of the name.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_procedure_of_the_name_hides_no_function_like_it() {
    let shop = Shop::open().await;
    shop.exec(
        "CREATE PROCEDURE $s.ruond(numeric) LANGUAGE sql AS 'SELECT 1'; \
         GRANT EXECUTE ON PROCEDURE $s.ruond TO $r",
    )
    .await;
    let named = |told: &Told| !told.near.is_empty();
    let told = shop.read("SELECT ruond(1.5)", named).await;
    shop.close().await;
    assert_eq!(told.near.first(), Some(&"round".to_owned()), "{told:?}");
    assert!(!told.near.iter().any(|name| name.contains("ruond")));
}

/// A database of a test's own: what fills its catalog, or locks it, is met by
/// no other test.
struct OwnDatabase {
    server: PgPool,
    owner: PgPool,
    name: String,
    adapter: PgAdapter,
}

impl OwnDatabase {
    /// With what `fixtures` create, every table of it readable.
    async fn open(fixtures: &[&str]) -> Self {
        // Provisions the role the grants name.
        drop(writable_adapter().await);
        let name = format!("advice{}", Uuid::new_v4().simple());
        let server_url = owner_url();
        let own_url = server_url.strip_suffix(TARGET_DB).expect("a database");
        let own_url = format!("{own_url}{name}");
        let server_owner = connect(&server_url).await;
        run(&server_owner, &format!("CREATE DATABASE {name}")).await;
        let owner = connect(&own_url).await;
        let readable = format!("ALTER DEFAULT PRIVILEGES GRANT SELECT ON TABLES TO {READ_ROLE}");
        run(&owner, &readable).await;
        for fixture in fixtures {
            run(&owner, &fixture.replace("$r", READ_ROLE)).await;
        }
        let database = Database {
            name: name.clone(),
            ..writable_database()
        };
        let (sizing, tasks) = (PoolSizing::default(), DetachedTasks::new());
        let adapter = PgAdapter::open(&server(), &database, sizing, tasks)
            .await
            .expect("the test's own database");
        Self {
            server: server_owner,
            owner,
            name,
            adapter,
        }
    }

    /// The names `sql` is answered with, sent until there are some.
    async fn near(&self, sql: &str) -> Vec<String> {
        let refused = self.refused(sql, Access::ReadOnly).await;
        refused.near_misses().to_vec()
    }

    /// The refusal of `sql`, sent until it names something, or often enough.
    async fn refused(&self, sql: &str, access: Access) -> DbRejection {
        let deadline = Instant::now() + PATIENCE / 4;
        loop {
            let query = ExecQuery {
                sql,
                binds: &[],
                statement_timeout_ms: None,
                row_limit: 10,
                access,
                dry_run: true,
                request_id: Uuid::new_v4(),
            };
            match self.adapter.execute(query).await {
                Err(ExecError::Rejected(rejection))
                    if !rejection.near_misses().is_empty() || Instant::now() >= deadline =>
                {
                    return rejection;
                }
                Err(ExecError::Rejected(_)) => {}
                other => panic!("{sql}: expected a refusal, got {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn close(self) {
        drop(self.adapter);
        self.owner.close().await;
        let drop = format!("DROP DATABASE {} WITH (FORCE)", self.name);
        run(&self.server, &drop).await;
    }
}

async fn connect(url: &str) -> PgPool {
    PgPoolOptions::new()
        .max_connections(1)
        .connect(url)
        .await
        .expect("target-db reachable; run `bin/dev up`")
}

async fn run(pool: &PgPool, sql: &str) {
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_owned()))
        .execute(pool)
        .await
        .unwrap_or_else(|err| panic!("{sql}: {err}"));
}

/// More names stand before the one meant than the lookup hands to the gateway,
/// by their order, their length or what they hold, and more functions share
/// one. It is found all the same, and within the budget there is.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_name_is_found_however_many_the_catalog_holds() {
    // Thousands of views take YugabyteDB minutes. The query is the one the
    // other tests here ask it.
    if is_yugabyte() {
        return;
    }
    let database = OwnDatabase::open(&[
        "DO $$ BEGIN FOR at IN 1..5000 LOOP \
           EXECUTE format('CREATE VIEW aa_%s AS SELECT 1 AS id', at); \
           IF at % 100 = 0 THEN COMMIT; END IF; \
         END LOOP; END $$",
        "DO $$ BEGIN FOR at IN 10000..10250 LOOP \
           EXECUTE format('CREATE VIEW yyy%s AS SELECT 1 AS id', at); \
           EXECUTE format('CREATE FUNCTION ruond_%s() RETURNS int LANGUAGE sql \
             AS $f$SELECT 1$f$', at); \
           EXECUTE format('CREATE FUNCTION ruondxx(%s) RETURNS int LANGUAGE sql \
             AS $f$SELECT 1$f$', (SELECT string_agg(CASE WHEN at & (1 << bit) = 0 \
               THEN 'int' ELSE 'text' END, ', ') FROM generate_series(0, 7) bit)); \
         END LOOP; END $$",
        "CREATE TABLE zzorders (total int); CREATE SCHEMA back; \
         CREATE TABLE back.zzinvoices (id int); GRANT USAGE ON SCHEMA back TO $r",
    ])
    .await;
    let mut told = Vec::new();
    for (sql, wanted) in [
        ("SELECT * FROM zzordres", "zzorders"),
        // Left out of the statement was the schema.
        ("SELECT * FROM zzinvoices", "back.zzinvoices"),
        ("SELECT * FROM public.zzinvoices", "back.zzinvoices"),
        ("SELECT * FROM archived_zzorders", "zzorders"),
        // Bare it would be the CTE.
        (
            "WITH zzorders AS (SELECT 1) SELECT * FROM public.zzordres",
            "public.zzorders",
        ),
        ("SELECT ruond(1.5)", "round"),
        // Its own table is no CTE to it.
        (
            "WITH zzorders AS (SELECT totla FROM zzorders) SELECT * FROM zzorders",
            "total",
        ),
    ] {
        told.push((sql, database.near(sql).await, wanted));
    }
    database.close().await;
    for (sql, near, wanted) in told {
        assert_eq!(
            near.first().map(String::as_str),
            Some(wanted),
            "{sql}: {near:?}"
        );
    }
}

/// What the catalog has answered is told, though it fails at the next
/// question: here the types of the columns, which it keeps waiting for.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_answer_outlives_the_failure_of_the_next() {
    // YugabyteDB takes no such lock.
    if is_yugabyte() {
        return;
    }
    let database = OwnDatabase::open(&["CREATE TABLE orders (total float8)"]).await;
    let mut locked = database.owner.begin().await.expect("a transaction");
    sqlx::raw_sql("LOCK TABLE pg_catalog.pg_enum IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .expect("the lock");
    let near = database
        .near("SELECT round(o.total, 2) FROM orders o")
        .await;
    locked.rollback().await.expect("the lock given back");
    database.close().await;
    assert!(
        near.contains(&"round(numeric,integer)".to_owned()),
        "{near:?}"
    );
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
    let not_label = "SELECT id FROM $s.orders WHERE id > 1 AND status NOT IN ('new', 'done')";
    let not_label = shop.read(not_label, typed).await;
    let sum = shop
        .refused("SELECT 1 + $1", &text, Access::ReadOnly, |_| true)
        .await;
    shop.exec(
        "DO $$ BEGIN EXECUTE 'CREATE TYPE $s.many AS ENUM (''a, b'', ' || (SELECT \
           string_agg(quote_literal('l' || at), ', ' ORDER BY at) FROM generate_series(1, 60) at) \
           || ')'; END $$; \
         CREATE TABLE $s.many_kinds (kind $s.many); GRANT SELECT ON $s.many_kinds TO $r",
    )
    .await;
    let many = shop
        .read("SELECT 1 FROM $s.many_kinds WHERE kind = 'x'", typed)
        .await;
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
        rounded.hint.ends_with(
            "o.total is double precision; it was given (double precision, integer); \
             cast argument 1 to numeric: o.total::numeric"
        ),
        "{rounded:?}"
    );
    assert_eq!(
        bound.message,
        "42883 operator does not exist for these types: ="
    );
    assert!(
        bound.hint.ends_with(
            "user_id is uuid; the types are uuid = text; \
             cast one side: $1::uuid, or user_id::text"
        ),
        "{bound:?}"
    );
    // No column is a clue there; the server's word is.
    assert!(
        sum.hint
            .ends_with("the types are integer + text; cast the text: $1::numeric"),
        "{sum:?}"
    );
    assert_eq!(label.message, "22P02 not a value of the enum type");
    assert_eq!(label.hint, "status takes 'new', 'paid', 'shipped'");
    assert_eq!(not_label.hint, label.hint);
    assert!(
        many.hint.starts_with("kind takes 'a, b', 'l1', 'l2',"),
        "{many:?}"
    );
    assert!(many.hint.ends_with(", 'l39' and more"), "{many:?}");
    assert_eq!(number.message, "22P02 invalid input syntax for an integer");
    assert_eq!(number.hint, "id is bigint");
    assert!(aggregate.message.contains("HAVING"), "{aggregate:?}");
}

/// The expression `hint` gives in place of a column, for `column`: what stands
/// from `start` to the first `end`.
fn expression(hint: &str, start: &str, end: &str, column: &str) -> String {
    let from = hint
        .find(start)
        .unwrap_or_else(|| panic!("{start}: {hint}"));
    let to = hint[from..].find(end).expect("its end") + from + end.len();
    let expression = hint[from..to].replace("col::text", &format!("{column}::text"));
    format!("({})", expression.replace(" col ", &format!(" {column} ")))
}

/// SQLSTATE `22P05` of a JSON value with a `\u0000` in it, which no encoding
/// can be blamed for. What is told instead is run, where Postgres may choose
/// what to evaluate first: a condition beside the read does not protect it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_json_value_text_cannot_hold_is_told_a_way_to_read_it() {
    let shop = Shop::open().await;
    shop.exec(
        r#"CREATE TABLE $s.docs (id int, payload json, note text);
           INSERT INTO $s.docs SELECT g,
             CASE WHEN g % 10 = 0 THEN '{"a":"x\u0000y","b":1}' ELSE '{"a":"ok","b":1}' END::json,
             CASE WHEN g % 10 = 0 THEN '["\u0000"]' ELSE '["ok"]' END
           FROM generate_series(1, 100) g;
           GRANT SELECT ON $s.docs TO $r"#,
    )
    .await;
    let mut told = Vec::new();
    // Over all rows: a cap could end the read before the first of these.
    for sql in [
        "SELECT max(payload ->> 'a') FROM $s.docs",
        // Whichever key is read.
        "SELECT count(payload -> 'b') FROM $s.docs",
        "SELECT count(payload::jsonb) FROM $s.docs",
        "SELECT count(note::jsonb) FROM $s.docs",
        "SELECT max(e.value) FROM $s.docs, json_each_text(payload) e",
        // A condition beside it, that reads as if it came first.
        "SELECT count(*) FROM $s.docs WHERE strpos(payload::text, '\\u0000') = 0 \
         AND payload ->> 'a' = 'ok'",
        r#"SELECT '{"a":"\u0000"}'::jsonb"#,
    ] {
        told.push((sql, shop.read(sql, |_| true).await));
    }
    let encoding = "SELECT convert_to('\u{20ac}', 'LATIN1')";
    let encoding = shop.read(encoding, |_| true).await;
    let hint = told[0].1.hint.clone();
    let mut answers = Vec::new();
    for (column, of_all, of_the_rest) in [("payload", 100, 90), ("note", 100, 90)] {
        let kept = expression(&hint, "replace(", "::json", column);
        let skipped = expression(&hint, "CASE ", " END", column);
        for (value, rows) in [(kept, of_all), (skipped, of_the_rest)] {
            for sql in [
                format!("SELECT count({value}::json -> 0), count({value}::jsonb) FROM $s.docs"),
                format!(
                    "SELECT count(*) FILTER (WHERE {value}::jsonb::text LIKE '%ok%'), \
                       count({value}::json) FROM $s.docs"
                ),
            ] {
                let answer = shop.rows(&sql, &[]).await;
                answers.push((sql, answer, rows));
            }
        }
    }
    let kept = expression(&hint, "replace(", "::json", "payload");
    let filtered = format!("SELECT count(*) FROM $s.docs WHERE {kept} ->> 'a' = 'ok'");
    let filtered = shop.rows(&filtered, &[]).await;
    let skipped = expression(&hint, "CASE ", " END", "payload");
    let each = format!("SELECT count(*) FROM $s.docs, json_each_text({skipped}) e");
    let each = shop.rows(&each, &[]).await;
    let replaced = format!("SELECT {kept} ->> 'a' FROM $s.docs WHERE id = 10");
    let replaced = shop.rows(&replaced, &[]).await;
    shop.close().await;

    for (sql, told) in told {
        assert_eq!(
            told.message, "22P05 a JSON value holds an escape that text cannot store (\\u0000)",
            "{sql}"
        );
        assert_eq!(told.hint, hint, "{sql}");
    }
    assert_eq!(
        encoding.message,
        "22P05 character cannot be converted between encodings"
    );
    for (sql, answer, rows) in answers {
        let read = answer[0].rsplit('|').next().map(str::to_owned);
        assert_eq!(read, Some(rows.to_string()), "{sql}: {answer:?}");
    }
    assert_eq!(filtered, ["90"]);
    assert_eq!(each, ["180"]);
    assert_eq!(replaced, ["x\u{fffd}y"]);
}

/// SQLSTATE `22023` says "invalid parameter value" of these all, and none has
/// a parameter in it. The way round is run where it is told to stand.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_json_value_of_another_shape_is_told_how_to_pass_it_by() {
    let shop = Shop::open().await;
    shop.exec(
        r#"CREATE TABLE $s.mixed (id int, col jsonb); INSERT INTO $s.mixed VALUES
             (1, '["a", "b"]'), (2, '{"key": "5"}'), (3, '7'), (4, 'null'), (5, NULL);
           GRANT SELECT ON $s.mixed TO $r"#,
    )
    .await;
    let mut told = Vec::new();
    for (sql, message, mended, answer) in [
        (
            "SELECT jsonb_array_elements_text(col) FROM $s.mixed",
            "22023 a JSON value that is not an array was read as one",
            "SELECT jsonb_array_elements_text($value) FROM $s.mixed",
            vec!["a", "b"],
        ),
        (
            "SELECT id FROM $s.mixed WHERE jsonb_array_length(col) > 1",
            "22023 a JSON value that is not an array was read as one",
            "SELECT id FROM $s.mixed WHERE jsonb_array_length($value) > 1",
            vec!["1"],
        ),
        (
            "SELECT k FROM $s.mixed, jsonb_object_keys(col) k",
            "22023 a JSON value that is not an object was read as one",
            "SELECT k FROM $s.mixed, jsonb_object_keys($value) k",
            vec!["key"],
        ),
        (
            "SELECT (col -> 'key')::int FROM $s.mixed WHERE id = 2",
            "22023 a JSON value of another type was cast to a number or boolean",
            "SELECT (col ->> 'key')::numeric FROM $s.mixed WHERE id = 2",
            vec!["5"],
        ),
        (
            "SELECT now() AT TIME ZONE 'Europe/Atlantis'",
            "22023 time zone name not recognized",
            "SELECT count(*) FROM pg_timezone_names WHERE name IN ('UTC', 'Europe/Paris')",
            vec!["2"],
        ),
    ] {
        let refused = shop.read(sql, |_| true).await;
        let value = refused.hint.contains("CASE ");
        let value = value.then(|| expression(&refused.hint, "CASE ", " END", "col"));
        let mended = mended.replace("$value", &value.unwrap_or_default());
        let rows = shop.rows(&mended, &[]).await;
        told.push((sql, refused, message, rows, answer));
    }
    shop.close().await;
    for (sql, refused, message, rows, answer) in told {
        assert_eq!(refused.message, message, "{sql}");
        assert!(!refused.hint.is_empty(), "{sql}: {refused:?}");
        assert_eq!(rows, answer, "{sql}: {refused:?}");
    }
}

/// The mistakes agents make most, each with the cast it was told and that cast
/// run: the server says only that there is no such operator or function.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_mismatch_is_told_the_cast_that_mends_it() {
    let shop = Shop::open().await;
    shop.exec(
        r#"CREATE TABLE $s.mix (code varchar(20), id uuid, f float8, n int, doc json, docb jsonb,
             raw text, status $s.order_status, at timestamptz);
           INSERT INTO $s.mix VALUES ('2026', '0b9c0000-0000-0000-0000-000000000001', 1.236, 1,
             '{"a": 1}', '{"a": 1, "ids": [1, 2]}', '{"a": {"b": 2}}', 'new', now());
           GRANT SELECT ON $s.mix TO $r"#,
    )
    .await;
    let mut told = Vec::new();
    for (sql, cast, mended) in [
        (
            "SELECT 1 FROM $s.mix WHERE code = 20261215190000",
            "put the number in quotes, or cast the text: code::numeric",
            "SELECT 1 FROM $s.mix WHERE code <> '20261215190000' AND code::numeric = 2026",
        ),
        (
            "SELECT 1 FROM $s.mix m WHERE m.id = m.raw",
            "cast one side: m.raw::uuid, or m.id::text",
            "SELECT 1 FROM $s.mix m WHERE m.id::text <> m.raw",
        ),
        (
            "SELECT left(id, 8) FROM $s.mix",
            "cast argument 1 to text: id::text",
            "SELECT left(id::text, 8) FROM $s.mix",
        ),
        (
            "SELECT round(avg(f), 2) FROM $s.mix",
            "cast argument 1 to numeric: (...)::numeric",
            "SELECT round(avg(f)::numeric, 2) FROM $s.mix",
        ),
        (
            "SELECT min(id) FROM $s.mix",
            "cast argument 1 to text: id::text",
            "SELECT min(id::text) FROM $s.mix",
        ),
        (
            "SELECT sum(docb ->> 'a') FROM $s.mix",
            "cast argument 1 to numeric: (...)::numeric",
            "SELECT sum((docb ->> 'a')::numeric) FROM $s.mix",
        ),
        (
            "SELECT 1 FROM $s.mix WHERE doc @> '{}'",
            "jsonb has more operators than json: doc::jsonb",
            "SELECT 1 FROM $s.mix WHERE doc::jsonb @> '{}'",
        ),
        (
            "SELECT raw ->> 'a' FROM $s.mix",
            "only JSON is read so: raw::jsonb",
            "SELECT raw::jsonb ->> 'a' FROM $s.mix",
        ),
        (
            "SELECT docb ->> 'a' ->> 'b' FROM $s.mix",
            "write -> for each step but the last",
            "SELECT docb -> 'a' ->> 'b' FROM $s.mix",
        ),
        (
            "SELECT 1 FROM $s.mix WHERE docb -> 'a' = 1",
            "take the value as text and cast that: (doc ->> 'key')::integer",
            "SELECT 1 FROM $s.mix WHERE (docb ->> 'a')::integer = 1",
        ),
        (
            "SELECT 1 FROM $s.mix WHERE id LIKE '0b9c%'",
            "a pattern matches text: id::text",
            "SELECT 1 FROM $s.mix WHERE id::text LIKE '0b9c%'",
        ),
        (
            "SELECT 1 FROM $s.mix m WHERE m.status NOT ILIKE 'x%'",
            "a pattern matches text: m.status::text",
            "SELECT 1 FROM $s.mix m WHERE m.status::text NOT ILIKE 'x%'",
        ),
        (
            "SELECT jsonb_array_elements(doc) FROM $s.mix",
            "cast argument 1 to jsonb: doc::jsonb",
            "SELECT jsonb_typeof(doc::jsonb) FROM $s.mix",
        ),
        (
            "SELECT date_trunc(at, 'day') FROM $s.mix",
            "swap the arguments: date_trunc(",
            "SELECT date_trunc('day', at) FROM $s.mix",
        ),
        (
            "SELECT 1 FROM $s.mix WHERE at > now() - 7",
            "a time is moved by an interval, as in - interval '7 days'",
            "SELECT 1 FROM $s.mix WHERE at > now() - interval '7 days'",
        ),
        // SQLSTATE 42804.
        (
            "SELECT coalesce(n, raw) FROM $s.mix",
            "the types are integer and text; cast one to the other's type, or both to text",
            "SELECT coalesce(n::text, raw) FROM $s.mix",
        ),
        (
            "SELECT 1 FROM $s.mix WHERE n",
            "a condition has to stand here, and this is integer; compare it with something",
            "SELECT 1 FROM $s.mix WHERE n <> 0",
        ),
        (
            "SELECT n FROM $s.mix UNION SELECT raw FROM $s.mix",
            "the types are integer and text; cast one to the other's type, or both to text",
            "SELECT count(*) FROM (SELECT n::text FROM $s.mix UNION SELECT raw FROM $s.mix) u",
        ),
        (
            "SELECT count(DISTINCT doc) FROM $s.mix",
            "cast json to jsonb, any other type to text",
            "SELECT count(DISTINCT doc::jsonb) FROM $s.mix",
        ),
        // SQLSTATE 42846.
        (
            "SELECT 1 FROM $s.mix WHERE n = ANY ((docb -> 'ids')::int[])",
            "jsonb has no cast to integer[]; a JSON array is read element by element: \
             ARRAY(SELECT jsonb_array_elements_text(x)::integer)",
            "SELECT 1 FROM $s.mix \
             WHERE n = ANY (ARRAY(SELECT jsonb_array_elements_text(docb -> 'ids')::integer))",
        ),
        (
            "SELECT at::bigint FROM $s.mix",
            "take the seconds: extract(epoch FROM at)",
            "SELECT extract(epoch FROM at)::bigint > 0 FROM $s.mix",
        ),
    ] {
        let refused = shop.read(sql, |told| told.hint.contains(cast)).await;
        let rows = shop.rows(mended, &[]).await;
        told.push((sql, refused, cast, rows));
    }
    shop.close().await;
    for (sql, refused, cast, rows) in told {
        assert!(refused.hint.contains(cast), "{sql}: {refused:?}");
        assert_eq!(rows.len(), 1, "{sql}");
    }
}

/// The type of a column the role may not see is the server's to say to whoever
/// asks it, and not passed on, wherever in the statement the column stands. Once
/// it is granted the same statement is told it.
#[tokio::test]
#[serial_test::parallel(world)]
async fn the_type_of_a_hidden_column_is_not_told() {
    use Access::{ReadOnly, ReadWrite};
    let shop = Shop::open().await;
    let statements = [
        (
            "SELECT id FROM $s.orders WHERE margin_secret LIKE total",
            ReadOnly,
        ),
        ("SELECT upper(o.margin_secret) FROM $s.orders o", ReadOnly),
        (
            "SELECT id FROM $s.orders WHERE margin_secret = status",
            ReadOnly,
        ),
        // By another name, out of a subquery or a CTE.
        (
            "SELECT * FROM (SELECT margin_secret AS s FROM $s.orders) x WHERE x.s = '{}'::jsonb",
            ReadOnly,
        ),
        (
            "WITH x AS (SELECT margin_secret AS s FROM $s.orders) \
             SELECT 1 FROM x WHERE x.s = '{}'::jsonb",
            ReadOnly,
        ),
        // With no name around the place, or only one that may be seen.
        (
            "SELECT 1 WHERE (SELECT margin_secret FROM $s.orders)",
            ReadOnly,
        ),
        (
            "SELECT 1 FROM $s.users WHERE email = (SELECT margin_secret FROM $s.orders)",
            ReadOnly,
        ),
        (
            "SELECT CASE WHEN true THEN user_id ELSE margin_secret END FROM $s.orders",
            ReadOnly,
        ),
        // Not named at all, or of a table that is not read.
        (
            "SELECT 1 FROM $s.orders o \
             WHERE ROW(o.*) = ROW(1, NULL, NULL, NULL, NULL, NULL, '{}'::jsonb)",
            ReadOnly,
        ),
        (
            "SELECT 1 FROM $s.orders x(a, b, c, d, e, f, g) WHERE g = '{}'::jsonb",
            ReadOnly,
        ),
        (
            "SELECT 1 WHERE (NULL::$s.orders).margin_secret = '{}'::jsonb",
            ReadOnly,
        ),
        (
            "INSERT INTO $s.orders VALUES (1, NULL, 1, NULL, NULL, NULL, 'x'::text)",
            ReadWrite,
        ),
    ];
    let said = |told: &Told| {
        ["given (", "the types are", "this is", "the column is"]
            .iter()
            .any(|types| told.hint.contains(types))
    };
    let (mut hidden, mut granted) = (Vec::new(), Vec::new());
    for (sql, access) in statements {
        // One answer can miss what the catalog had to say.
        for _ in 0..3 {
            hidden.push((sql, shop.refused_once(sql, &[], access).await));
        }
    }
    let beside = shop.read("SELECT upper(o.id) FROM $s.orders o", said).await;
    shop.exec("GRANT SELECT ON $s.orders TO $r").await;
    for (sql, access) in statements {
        granted.push((sql, shop.refused(sql, &[], access, said).await));
    }
    shop.close().await;
    assert!(said(&beside), "{beside:?}");
    for (sql, answer) in hidden {
        assert!(!said(&answer), "{sql}: {answer:?}");
        assert!(!answer.hint.contains("integer"), "{sql}: {answer:?}");
    }
    for (sql, answer) in granted {
        assert!(
            said(&answer) && answer.hint.contains("integer"),
            "{sql}: {answer:?}"
        );
    }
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

/// A refused write is looked up by the read role, whose search path and
/// schemas are its own: a bare name is told of when it can be one table only,
/// a table by its schema, and nothing of a schema this role may not use.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_refused_write_is_answered_from_the_table_it_named() {
    let database = OwnDatabase::open(&[
        "CREATE SCHEMA sales; CREATE SCHEMA shut; GRANT USAGE ON SCHEMA sales TO $r; \
         CREATE TABLE sales.orders (net_total int); CREATE TABLE public.orders (gross_total int); \
         CREATE TABLE sales.pg_class (note text); \
         CREATE TABLE sales.bills (email text); CREATE TABLE shut.notes (email text)",
        "DO $$ BEGIN EXECUTE format('ALTER ROLE %I IN DATABASE %I SET search_path = sales, pg_catalog', \
           current_user, current_database()); END $$",
    ])
    .await;
    let write = async |sql: &str| {
        let written = database.refused(sql, Access::ReadWrite).await;
        (
            written.near_misses().to_vec(),
            written.hint().map(str::to_owned),
        )
    };
    let unknown = write("UPDATE orders SET totla = 1").await;
    let shadowed = write("UPDATE pg_class SET relnme = 'x'").await;
    let single = write("UPDATE bills SET emial = 'x'").await;
    let shut = "UPDATE bills b SET email = n.email FROM shut.notes n WHERE b.emial = 'x'";
    let shut = write(shut).await;
    let relation = write("UPDATE ordesr SET x = 1").await;
    database.close().await;
    assert_eq!(unknown, (vec![], None), "either table could be meant");
    assert_eq!(shadowed, unknown, "sales has a pg_class of its own");
    assert_eq!(single.0, ["email"], "{single:?}");
    assert_eq!(shut.0, ["b.email"], "{shut:?}");
    assert_eq!(
        relation.0,
        ["public.orders", "sales.orders"],
        "{relation:?}"
    );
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

/// `sql` as a read that has just run out of its time.
fn slow(sql: &str) -> ExecQuery<'_> {
    ExecQuery {
        sql,
        binds: &[],
        statement_timeout_ms: None,
        row_limit: 10,
        access: Access::ReadOnly,
        dry_run: false,
        request_id: Uuid::new_v4(),
    }
}

/// What took a read its time: the table most of the plan's work is on, all of
/// its partitions together, by the names the role may see.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_slow_read_is_told_the_table_its_time_went_to() {
    let database = OwnDatabase::open(&[
        "CREATE TABLE events (id bigint PRIMARY KEY, account_id int, day date, note text, \
           secret int); \
         INSERT INTO events SELECT g, g % 100, '2026-01-01'::date + g % 60, 'n' || g, g \
           FROM generate_series(1, 30000) g; \
         CREATE INDEX ON events (account_id, day) WHERE account_id > 5; \
         CREATE INDEX ON events (secret); CREATE INDEX ON events (lower(note)); \
         CREATE TABLE few (id int, note text); \
         INSERT INTO few SELECT g, 'n' || g FROM generate_series(1, 300) g; \
         CREATE TABLE parts (id int, day date) PARTITION BY RANGE (day); \
         CREATE TABLE parts_1 PARTITION OF parts FOR VALUES FROM ('2026-01-01') TO ('2026-02-01'); \
         CREATE TABLE parts_2 PARTITION OF parts FOR VALUES FROM ('2026-02-01') TO ('2026-04-01'); \
         INSERT INTO parts SELECT g, '2026-01-01'::date + g % 60 FROM generate_series(1, 30000) g; \
         CREATE TABLE hidden AS SELECT g AS id FROM generate_series(1, 30000) g; \
         CREATE VIEW shown AS SELECT id FROM hidden; \
         REVOKE SELECT ON hidden, events FROM $r; \
         GRANT SELECT (id, account_id, day, note) ON events TO $r",
        "ANALYZE",
    ])
    .await;
    let param = [QueryParam::Json(json!([1, 2]))];
    let mut told = Vec::new();
    for (sql, params, wanted) in [
        // Not the index on a column the role may not see.
        (
            "SELECT count(*) FROM events WHERE note LIKE '%x%'",
            &[][..],
            "it reads all of public.events (about 30 thousand rows); filter on an indexed column, \
             the first of any of these: (id), (account_id, day) WHERE (account_id > 5), \
             (lower(note))",
        ),
        // Once for each row of the table it is written around.
        (
            "SELECT id, (SELECT count(*) FROM events e WHERE e.note = f.note) FROM few f",
            &[],
            "it reads all of public.events (about 30 thousand rows) about 300 times; ",
        ),
        (
            "SELECT count(*) FROM parts WHERE id % 7 = 0 AND id <> ALL ($1::int[])",
            &param,
            "it reads all of public.parts (about 30 thousand rows); there is no index on it for \
             a filter to use",
        ),
        // Too few to be why, and none that may be named.
        ("SELECT pg_sleep(1) FROM few", &[], ""),
        // Not read whole: it stops at the first row.
        ("SELECT pg_sleep(1), id FROM events LIMIT 1", &[], ""),
        ("SELECT pg_sleep(60)", &[], ""),
        ("SELECT max(id) FROM shown", &[], ""),
        // No plan to be had.
        ("SHOW server_version", &[], ""),
    ] {
        let mut answer = None;
        // It gives up after a second, which a busy box can need.
        for _ in 0..20 {
            answer = database.adapter.why_slow(&slow(sql), params).await;
            if answer.is_some() || wanted.is_empty() {
                break;
            }
        }
        // YugabyteDB says how it spreads an index.
        let answer = answer.unwrap_or_default();
        let answer = answer.replace(" HASH", "").replace(" ASC", "");
        told.push((sql, answer, wanted));
    }
    let write = ExecQuery {
        access: Access::ReadWrite,
        ..slow("DELETE FROM events")
    };
    let write = database.adapter.why_slow(&write, &[]).await;
    database.close().await;

    assert_eq!(write, None);
    for (sql, told, wanted) in told {
        assert!(
            told.starts_with(wanted) && told.is_empty() == wanted.is_empty(),
            "{sql}: {told:?}"
        );
    }
}

/// A plan that does not come is waited for a second, and no longer; a caller
/// that is gone, or `cancel_query`, stops it at once.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_plan_that_does_not_come_is_given_up_on_and_can_be_cancelled() {
    // YugabyteDB takes no such lock.
    if is_yugabyte() {
        return;
    }
    let database = OwnDatabase::open(&["CREATE TABLE events (id int)"]).await;
    let mut locked = database.owner.begin().await.expect("a transaction");
    sqlx::raw_sql("LOCK TABLE events IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *locked)
        .await
        .expect("the lock");
    // Of the backends that wait for that lock, the one tagged with `request`.
    let waits = async |request: Uuid, wanted: bool| {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type = 'Lock' \
                 AND query LIKE 'EXPLAIN %' AND position($1 in application_name) > 0)",
            )
            .bind(request.simple().to_string())
            .fetch_one(&database.server)
            .await
            .expect("activity");
            if waits == wanted {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };

    let started = Instant::now();
    let sql = "SELECT * FROM events";
    let given_up = database.adapter.why_slow(&slow(sql), &[]).await;
    let took = started.elapsed();

    let mut dropped = Vec::new();
    let mut cancelled = Vec::new();
    // Each has 800 ms to be seen waiting in, so it is tried again.
    for _ in 0..10 {
        let query = slow(sql);
        let seen = tokio::select! {
            _ = database.adapter.why_slow(&query, &[]) => false,
            seen = waits(query.request_id, true) => seen,
        };
        if seen {
            let since = Instant::now();
            assert!(
                waits(query.request_id, false).await,
                "still waits for its lock"
            );
            dropped.push(since.elapsed());
        }
        let query = slow(sql);
        let cancel = async {
            waits(query.request_id, true).await;
            database.adapter.cancel_request(query.request_id).await
        };
        let (told, signalled) = tokio::join!(database.adapter.why_slow(&query, &[]), cancel);
        assert_eq!(told, None);
        cancelled.extend(signalled.ok().filter(|signalled| *signalled));
        if !dropped.is_empty() && !cancelled.is_empty() {
            break;
        }
    }
    locked.rollback().await.expect("the lock given back");
    database.close().await;

    assert_eq!(given_up, None);
    assert!(took < Duration::from_millis(1_500), "{took:?}");
    assert!(
        !dropped.is_empty() && !cancelled.is_empty(),
        "never seen to wait"
    );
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
