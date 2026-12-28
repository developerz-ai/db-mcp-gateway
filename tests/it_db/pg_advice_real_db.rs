//! What a refused statement is told about the catalog, against `target-db`
//! (`bin/dev up`): for each mistake agents repeat, the answer that makes the
//! next call right — from the tables that can be named there, as the read role
//! sees them, and never a value from a row.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::TestRunner;
use serde_json::{Value, json};
use sqlx::postgres::{PgPool, PgPoolOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use db_mcp_gateway::audit::drain::DetachedTasks;
use db_mcp_gateway::config::{Database, Server};
use db_mcp_gateway::exec::{
    Access, DbAdapter, DbRejection, ExecError, ExecQuery, ExplainQuery, GuardedSql, PgAdapter,
    PoolSizing, QueryParam,
};

use super::pg_unnamed_statements_real_db::connect_target;
use crate::common::audit::latest_audit;
use crate::common::gateway::spawn_logged_in;
use crate::common::idp::MockUser;
use crate::common::mcp::call_tool;
use crate::common::pg_target::{
    READ_ROLE, TARGET_DB, TARGET_HOST, config_yaml, is_yugabyte, owner_url, server,
    writable_adapter, writable_database,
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
        let adapter = Self::adapter(&name, server().port).await;
        Self {
            server: server_owner,
            owner,
            name,
            adapter,
        }
    }

    /// One over what listens on `port`, the target or a relay to it.
    async fn adapter(name: &str, port: u16) -> PgAdapter {
        let server = Server { port, ..server() };
        let database = Database {
            name: name.to_owned(),
            ..writable_database()
        };
        let (sizing, tasks) = (PoolSizing::default(), DetachedTasks::new());
        PgAdapter::open(&server, &database, sizing, tasks)
            .await
            .expect("the test's own database")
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
/// can be blamed for. What is told is put in place of the column in the very
/// statement refused, and changes nothing but such an escape: `\\u0000` is a
/// backslash and a word.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_json_value_text_cannot_hold_is_told_a_way_to_read_it() {
    let shop = Shop::open().await;
    shop.exec(
        r#"CREATE TABLE $s.docs (id int, payload json, note text);
           INSERT INTO $s.docs SELECT id, payload::json, payload FROM (VALUES
             (1, '{"a":"ok","b":1}'), (2, '{"a":"x\u0000y","b":1}'),
             (3, '{"a":"c:\\u0000","b":1}'), (4, '{"a":"\\u0000|\u0000|\\\u0000","b":1}')
           ) AS d(id, payload);
           GRANT SELECT ON $s.docs TO $r"#,
    )
    .await;
    let mut told = Vec::new();
    // Over all rows: a cap could end the read before the first of these.
    for (sql, column, rows) in [
        (
            "SELECT count(DISTINCT payload ->> 'a') FROM $s.docs",
            "payload",
            "4",
        ),
        // Whichever key is read.
        ("SELECT count(payload -> 'b') FROM $s.docs", "payload", "4"),
        ("SELECT count(payload::jsonb) FROM $s.docs", "payload", "4"),
        ("SELECT count(note::jsonb) FROM $s.docs", "note", "4"),
        (
            "SELECT count(e.value) FROM $s.docs, json_each_text(payload) e",
            "payload",
            "8",
        ),
        // A condition beside it, that reads as if it came first.
        (
            "SELECT count(*) FROM $s.docs WHERE strpos(payload::text, '\\u0000') = 0 \
             AND payload ->> 'a' = 'ok'",
            "payload",
            "1",
        ),
    ] {
        let refused = shop.read(sql, |_| true).await;
        let mended = expression(&refused.hint, "replace(", "::json", column);
        let mended = shop.rows(&sql.replace(column, &mended), &[]).await;
        told.push((sql, refused, mended, rows));
    }
    let literal = shop
        .read(r#"SELECT '{"a":"\u0000"}'::jsonb"#, |_| true)
        .await;
    let encoding = "SELECT convert_to('\u{20ac}', 'LATIN1')";
    let encoding = shop.read(encoding, |_| true).await;
    let hint = told[0].1.hint.clone();
    let mended = |column: &str| expression(&hint, "replace(", "::json", column);
    let read = format!(
        "SELECT {} ->> 'a' FROM $s.docs ORDER BY id",
        mended("payload")
    );
    let read = shop.rows(&read, &[]).await;
    // Behind any number of backslashes: of an even one, all are text.
    let behind = |backslashes: &str, holds: &str| {
        format!(
            "SELECT count(*), count(*) FILTER (WHERE {holds}) FROM (SELECT at, '{{\"a\":\"é\\n' || \
               repeat(chr(92), {backslashes}) || 'u0000' || chr(92) || '\"\"}}' AS doc \
             FROM generate_series(0, 9) at) d"
        )
    };
    let kept = format!("{}::jsonb = doc::jsonb", mended("doc"));
    let kept = shop.rows(&behind("2 * at", &kept), &[]).await;
    let taken_out = format!(
        "{} ->> 'a' = 'é' || chr(10) || repeat(chr(92), at) || '\"'",
        mended("doc")
    );
    let taken_out = shop.rows(&behind("2 * at + 1", &taken_out), &[]).await;
    shop.close().await;

    let message = "22P05 a JSON value holds an escape that text cannot store (\\u0000)";
    for (sql, refused, mended, rows) in told {
        assert_eq!(refused.message, message, "{sql}");
        assert_eq!(refused.hint, hint, "{sql}");
        assert_eq!(mended, [rows], "{sql}");
    }
    assert_eq!((literal.message.as_str(), &literal.hint), (message, &hint));
    assert_eq!(
        encoding.message,
        "22P05 character cannot be converted between encodings"
    );
    assert_eq!(read, ["ok", "xy", r"c:\u0000", r"\u0000||\"]);
    assert_eq!(
        (kept, taken_out),
        (vec!["10|10".into()], vec!["10|10".into()])
    );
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
            "SELECT timestamptz '2026-01-01 00:00+00' AT TIME ZONE 'Europe/Atlantis' > 'epoch'",
            "22023 time zone name not recognized",
            "SELECT timestamptz '2026-01-01 00:00+00' AT TIME ZONE 'Europe/Paris' > 'epoch'",
            vec!["true"],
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

/// The mistakes agents make most: the server says only that there is no such
/// operator or function. What each is told is done to the very statement
/// refused, which then runs, and to the right answer.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_mismatch_is_told_the_cast_that_mends_it() {
    let shop = Shop::open().await;
    shop.exec(
        r#"CREATE TABLE $s.mix (code varchar(20), id uuid, ref text, f float8, n int, doc json,
             list json, docb jsonb, raw text, status $s.order_status, at timestamptz);
           INSERT INTO $s.mix VALUES ('20261215190000', '0b9c0000-0000-0000-0000-000000000001',
             '0b9c0000-0000-0000-0000-000000000001', 1.236, 1, '{"a": 1}', '[1, 2]',
             '{"a": 1, "ids": [1, 2], "b": {"c": 2}}', '{"a": 3}', 'new', now());
           GRANT SELECT ON $s.mix TO $r"#,
    )
    .await;
    let mut told = Vec::new();
    // The statement, what it is told, and each way to do that: what to write in
    // place of what.
    for (sql, hint, edits, rows) in [
        (
            "SELECT 1 FROM $s.mix WHERE code = 20261215190000",
            "put the number in quotes, or cast the text: code::numeric",
            vec![
                ("20261215190000", "'20261215190000'"),
                ("code", "code::numeric"),
            ],
            vec!["1"],
        ),
        (
            "SELECT 1 FROM $s.mix m WHERE m.id = m.ref",
            "cast one side: m.ref::uuid, or m.id::text",
            vec![("m.ref", "m.ref::uuid"), ("m.id", "m.id::text")],
            vec!["1"],
        ),
        (
            "SELECT left(id, 8) FROM $s.mix",
            "cast argument 1 to text: id::text",
            vec![("id", "id::text")],
            vec!["0b9c0000"],
        ),
        (
            "SELECT round(avg(f), 2) FROM $s.mix",
            "cast argument 1 to numeric: (...)::numeric",
            vec![("avg(f)", "(avg(f))::numeric")],
            vec!["1.24"],
        ),
        (
            "SELECT min(id) FROM $s.mix",
            "cast argument 1 to text: id::text",
            vec![("id", "id::text")],
            vec!["0b9c0000-0000-0000-0000-000000000001"],
        ),
        (
            "SELECT sum(docb ->> 'a') FROM $s.mix",
            "cast argument 1 to numeric: (...)::numeric",
            vec![("docb ->> 'a'", "(docb ->> 'a')::numeric")],
            vec!["1"],
        ),
        (
            "SELECT 1 FROM $s.mix WHERE doc @> '{}'",
            "jsonb has more operators than json: doc::jsonb",
            vec![("doc", "doc::jsonb")],
            vec!["1"],
        ),
        (
            "SELECT raw ->> 'a' FROM $s.mix",
            "only JSON is read so: raw::jsonb",
            vec![("raw", "raw::jsonb")],
            vec!["3"],
        ),
        (
            "SELECT docb ->> 'b' ->> 'c' FROM $s.mix",
            "write -> for each step but the last",
            vec![("->> 'b'", "-> 'b'")],
            vec!["2"],
        ),
        (
            "SELECT 1 FROM $s.mix WHERE docb -> 'a' = 1",
            "take the value as text and cast that: (doc ->> 'key')::integer",
            vec![("docb -> 'a'", "(docb ->> 'a')::integer")],
            vec!["1"],
        ),
        (
            "SELECT 1 FROM $s.mix WHERE id LIKE '0b9c%'",
            "a pattern matches text: id::text",
            vec![("id", "id::text")],
            vec!["1"],
        ),
        (
            "SELECT 1 FROM $s.mix m WHERE m.status NOT ILIKE 'x%'",
            "a pattern matches text: m.status::text",
            vec![("m.status", "m.status::text")],
            vec!["1"],
        ),
        (
            "SELECT jsonb_array_elements(list) FROM $s.mix",
            "cast argument 1 to jsonb: list::jsonb",
            vec![("list", "list::jsonb")],
            vec!["1", "2"],
        ),
        (
            "SELECT date_trunc(at, 'day') <= now() FROM $s.mix",
            "swap the arguments: date_trunc(",
            vec![("at, 'day'", "'day', at")],
            vec!["true"],
        ),
        (
            "SELECT 1 FROM $s.mix WHERE at > now() - 7",
            "a time is moved by an interval, as in - interval '7 days'",
            vec![("- 7", "- interval '7 days'")],
            vec!["1"],
        ),
        // SQLSTATE 42804.
        (
            "SELECT coalesce(n, raw) FROM $s.mix",
            "the types are integer and text; cast one to the other's type, or both to text",
            vec![("n,", "n::text,")],
            vec!["1"],
        ),
        (
            "SELECT 1 FROM $s.mix WHERE n",
            "a condition has to stand here, and this is integer; compare it with something",
            vec![("WHERE n", "WHERE n <> 0")],
            vec!["1"],
        ),
        (
            "SELECT n FROM $s.mix UNION SELECT raw FROM $s.mix ORDER BY 1",
            "the types are integer and text; cast one to the other's type, or both to text",
            vec![("SELECT n", "SELECT n::text")],
            vec!["1", r#"{"a": 3}"#],
        ),
        (
            "SELECT count(DISTINCT doc) FROM $s.mix",
            "cast json to jsonb, any other type to text",
            vec![("doc", "doc::jsonb")],
            vec!["1"],
        ),
        // SQLSTATE 42846.
        (
            "SELECT 1 FROM $s.mix WHERE n = ANY ((docb -> 'ids')::int[])",
            "jsonb has no cast to integer[]; a JSON array is read element by element: \
             ARRAY(SELECT jsonb_array_elements_text(x)::integer)",
            vec![(
                "(docb -> 'ids')::int[]",
                "ARRAY(SELECT jsonb_array_elements_text(docb -> 'ids')::integer)",
            )],
            vec!["1"],
        ),
        (
            "SELECT at::bigint > 0 FROM $s.mix",
            "take the seconds: extract(epoch FROM at)",
            vec![("at", "extract(epoch FROM at)")],
            vec!["true"],
        ),
    ] {
        let refused = shop.read(sql, |told| told.hint.contains(hint)).await;
        let mut mended = Vec::new();
        for (what, by) in edits {
            assert!(sql.contains(what), "{sql}: {what}");
            mended.push(shop.rows(&sql.replacen(what, by, 1), &[]).await);
        }
        told.push((sql, refused, hint, mended, rows));
    }
    shop.close().await;
    for (sql, refused, hint, mended, rows) in told {
        assert!(refused.hint.contains(hint), "{sql}: {refused:?}");
        for answer in mended {
            assert_eq!(answer, rows, "{sql}");
        }
    }
}

/// A JSON array is one value to an `IN`. Only where nothing else stands in the
/// list, and no `NOT` before it, is `= ANY` the same question.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_array_in_a_list_is_told_the_way_only_where_it_is_all_of_it() {
    let shop = Shop::open().await;
    let array = QueryParam::Json(json!(["row-data@example.com", "b"]));
    let text = || QueryParam::Text("c".to_owned());
    let said = |told: &Told| told.hint.contains("the types are");
    let of_one = "SELECT count(*) FROM $s.users WHERE email IN ($1)";
    let params = [array.clone()];
    let told = shop.refused(of_one, &params, Access::ReadOnly, said).await;
    let mended = of_one.replace("IN ($1)", "= ANY ($1)");
    let mended = shop.rows(&mended, &params).await;
    let of_text = "SELECT count(*) >= 0 FROM $s.users WHERE id IN ($1)";
    let id = [QueryParam::Text(Uuid::new_v4().to_string())];
    let cast = shop.refused(of_text, &id, Access::ReadOnly, said).await;
    let mut cast_rows = Vec::new();
    for (what, by) in [("$1", "$1::uuid"), ("id", "id::text")] {
        cast_rows.extend(shop.rows(&of_text.replacen(what, by, 1), &id).await);
    }
    let mut others = Vec::new();
    for (list, params) in [
        ("NOT IN ($1)", vec![array.clone()]),
        ("NOT IN ($1, $2)", vec![array.clone(), text()]),
        ("IN ($1, $2)", vec![array.clone(), text()]),
        ("IN ($2, $1)", vec![array, text()]),
    ] {
        let sql = format!("SELECT count(*) FROM $s.users WHERE email {list}");
        let told = shop.refused(&sql, &params, Access::ReadOnly, said).await;
        others.push((list, told));
    }
    shop.close().await;
    let way = "an array in `params` is a list to = ANY ($1), not to IN ($1)";
    assert!(told.hint.ends_with(way), "{told:?}");
    assert_eq!(mended, ["1"]);
    let way = "cast one side: $1::uuid, or id::text";
    assert!(cast.hint.ends_with(way), "{cast:?}");
    assert_eq!(cast_rows, ["true", "true"]);
    for (list, told) in others {
        assert!(
            told.hint.contains("the types are text "),
            "{list}: {told:?}"
        );
        assert!(!told.hint.contains("ANY"), "{list}: {told:?}");
        assert!(!told.hint.contains("::"), "{list}: {told:?}");
    }
}

/// An empty list compared with an enum's column is one of that enum, whose type
/// the driver looks up; and a write takes one as a read does.
#[tokio::test]
#[serial_test::parallel(world)]
async fn an_empty_list_is_taken_for_a_type_of_the_schema_and_by_a_write() {
    let shop = Shop::open().await;
    shop.exec("INSERT INTO $s.orders (id, status) VALUES (1, 'new'), (2, 'paid')")
        .await;
    let empty = [QueryParam::Json(json!([]))];
    let mut read = Vec::new();
    for condition in ["status = ANY ($1)", "status <> ALL ($1)"] {
        let sql = format!("SELECT count(*) FROM $s.orders WHERE {condition}");
        read.extend(shop.rows(&sql, &empty).await);
    }
    let mut changed = Vec::new();
    for condition in ["id = ANY ($1)", "id <> ALL ($1)"] {
        let sql = shop.sql(&format!("DELETE FROM $s.users WHERE {condition}"));
        let query = ExecQuery {
            access: Access::ReadWrite,
            dry_run: true,
            ..slow(&sql)
        };
        let deleted = shop.adapter.execute_with_params(query, &empty).await;
        changed.push(deleted.expect("a write").rows_affected);
    }
    shop.close().await;
    assert_eq!(read, ["0", "2"]);
    assert_eq!(changed, [Some(0), Some(1)]);
}

/// Bare names of what a statement can hold past ASCII, as Postgres itself reads
/// them. One that is read as less than it is would not be known for the hidden
/// column it names, and be told by a name it does not have.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_name_is_read_as_postgres_reads_it_or_not_at_all() {
    // Letters, digits and blanks of other scripts, and what is none of these.
    const PIECES: &[char] = &[
        'a', 'Z', '_', 'é', 'É', 'ß', '🙂', '\u{85}', '\u{a0}', '\u{301}', '\u{661}', '\u{200b}',
        '\u{2028}', '\u{3000}', '\u{ff19}', '0', '$',
    ];
    let first = proptest::sample::select(&PIECES[..PIECES.len() - 2]);
    let rest = proptest::collection::vec(proptest::sample::select(PIECES), 0..24);
    let drawn = (first, rest);
    let mut runner = TestRunner::default();
    let mut written: Vec<String> = (0..32)
        .map(|at| {
            let (first, rest) = drawn.new_tree(&mut runner).expect("a name").current();
            format!("{first}{at}_{}", String::from_iter(rest))
        })
        .collect();
    // Longer than Postgres reads one, by itself and in every run.
    written.push(format!("a32_{}", "é".repeat(40)));
    let shop = Shop::open().await;
    shop.exec(&format!(
        "CREATE TABLE $s.odd (seen int, {} int); GRANT SELECT (seen) ON $s.odd TO $r",
        written.join(" int, ")
    ))
    .await;
    let named: Vec<String> = sqlx::query_scalar(
        "SELECT attname::text FROM pg_attribute \
         WHERE attrelid = ($1 || '.odd')::regclass AND attnum > 1 ORDER BY attnum",
    )
    .bind(&shop.schema)
    .fetch_all(&shop.owner)
    .await
    .expect("the names");
    let compared = |name: &str| format!("SELECT 1 FROM $s.odd WHERE {name} = '{{}}'::jsonb");
    let (mut hidden, mut missing, mut granted) = (Vec::new(), Vec::new(), Vec::new());
    for name in &written {
        hidden.push(shop.read(&compared(name), |_| true).await);
        // Another one from its start on: its end can be more than is read.
        missing.push(
            shop.read(&format!("SELECT x{name} FROM $s.odd"), |_| true)
                .await,
        );
    }
    // Before the wait for what an answer may lack the first time.
    assert_eq!(named.len(), written.len());
    assert!(!named.iter().any(|name| name.starts_with('x')), "{named:?}");
    for (at, name) in written.iter().enumerate() {
        let (hidden, missing) = (&hidden[at], &missing[at]);
        assert!(!hidden.hint.contains("integer"), "{name:?}: {hidden:?}");
        let whole = format!("42703 column does not exist: x{name}");
        assert!(
            missing.message == whole || missing.message == "42703 column does not exist",
            "{name:?}: {missing:?}"
        );
    }
    shop.exec("GRANT SELECT ON $s.odd TO $r").await;
    for (name, named) in written.iter().zip(&named) {
        let certain = *named == name.to_ascii_lowercase() && !name.contains('É');
        let told = |told: &Told| !certain || told.hint.contains(" is ");
        granted.push((certain, shop.read(&compared(name), told).await));
    }
    shop.close().await;

    for (at, name) in written.iter().enumerate() {
        let (certain, granted) = &granted[at];
        let column = format!("{} is integer", named[at]);
        assert_eq!(
            granted.hint.contains(&column),
            *certain,
            "{name:?}: {granted:?}"
        );
        // The catalog is not asked for a name with a control character in it.
        let types = granted.hint.contains("the types are integer = jsonb");
        let asked = *certain && !name.contains(char::is_control);
        assert_eq!(types, asked, "{name:?}: {granted:?}");
    }
    let certain = granted.iter().filter(|(certain, _)| *certain).count();
    assert!(certain > 0 && certain < written.len(), "{written:?}");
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
    let empty = [QueryParam::Json(json!([]))];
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
        // With its params bound as the read had them, also where the first
        // question for their type is refused.
        (
            "SELECT count(*) FROM events WHERE $1::int[] IS NULL OR id <> ALL ($1)",
            &empty,
            "it reads all of public.events (about 30 thousand rows); ",
        ),
        (
            "SELECT count(*) FROM events WHERE $1::uuid[] IS NULL OR note <> ALL ($1)",
            &empty,
            "it reads all of public.events (about 30 thousand rows); ",
        ),
        (
            "SELECT count(*) FROM events WHERE note LIKE '%x%' AND id <> ALL ($1)",
            &empty,
            "it reads all of public.events (about 30 thousand rows); ",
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

/// Between the gateway and the target, and gives what is asked about a slow read
/// two and a half hours on the target in place of its 800 ms: whatever ends it
/// sooner is not that.
struct NoDeadline {
    port: u16,
    given: Arc<AtomicUsize>,
}

impl NoDeadline {
    async fn start() -> Self {
        let listener = TcpListener::bind((TARGET_HOST, 0)).await.expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let given: Arc<AtomicUsize> = Arc::default();
        let counted = given.clone();
        tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                tokio::spawn(Self::serve(client, counted.clone()));
            }
        });
        Self { port, given }
    }

    async fn serve(mut client: TcpStream, given: Arc<AtomicUsize>) {
        // As long as each other: a message says how long it is.
        const SHORT: &[u8] = b"statement_timeout = 800;";
        const LONG: &[u8] = b"statement_timeout = 9e6;";
        let mut server = connect_target(&client).await;
        let (mut from_client, mut to_client) = client.split();
        let (mut from_server, mut to_server) = server.split();
        let asks = async {
            let mut asked = vec![0u8; 65536];
            while let Ok(n @ 1..) = from_client.read(&mut asked).await {
                let sent = &mut asked[..n];
                if let Some(at) = sent.windows(SHORT.len()).position(|part| part == SHORT) {
                    sent[at..at + LONG.len()].copy_from_slice(LONG);
                    given.fetch_add(1, Ordering::SeqCst);
                }
                if to_server.write_all(sent).await.is_err() {
                    return;
                }
            }
        };
        tokio::select! {
            () = asks => {}
            _ = tokio::io::copy(&mut from_server, &mut to_client) => {}
        }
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

    // From here on no deadline of the target's own ends the wait.
    let relay = NoDeadline::start().await;
    let adapter = OwnDatabase::adapter(&database.name, relay.port).await;
    let mut dropped = Vec::new();
    let mut cancelled = Vec::new();
    // Each has a second to be seen waiting in, so it is tried again.
    for _ in 0..10 {
        let query = slow(sql);
        let seen = tokio::select! {
            _ = adapter.why_slow(&query, &[]) => false,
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
            adapter.cancel_request(query.request_id).await
        };
        let (told, signalled) = tokio::join!(adapter.why_slow(&query, &[]), cancel);
        assert_eq!(told, None);
        cancelled.extend(signalled.ok().filter(|signalled| *signalled));
        if !dropped.is_empty() && !cancelled.is_empty() {
            break;
        }
    }
    locked.rollback().await.expect("the lock given back");
    drop(adapter);
    database.close().await;

    assert_eq!(given_up, None);
    assert!(relay.given.load(Ordering::SeqCst) > 0, "it kept its 800 ms");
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
/// the refusal alone, and neither what the caller wrote around the name.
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
    let sql = shop.sql("SELECT o /* of a customer */ . -- in euros\n price FROM $s.orders AS o");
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
    let message = "42703 column does not exist: o.price";
    assert_eq!(body["message"], message, "{body}");
    assert_eq!(row.outcome, "undefined_object");
    let kept = row.error_message.expect("a message");
    assert_eq!(kept, message);
}
