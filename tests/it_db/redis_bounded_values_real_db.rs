//! Bounds that cannot be a rewrite, against Redis AND Dragonfly: set
//! algebra past the row limit is refused, and a value or a range past the
//! byte budget is never fetched — with server-side evidence from `INFO`.

use crate::common::redis_target::{
    Flavor, adapter, admin, admin_cmd, calls, delete_keys, ok, run, seed, texts, unique_key,
};
use db_mcp_gateway::exec::{ExecError, MAX_RESULT_BYTES, PoolSizing};
use serde_json::{Value, json};

#[tokio::test]
#[serial_test::parallel(world)]
async fn set_algebra_past_the_row_limit_is_refused() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (x, y) = (unique_key("sx"), unique_key("sy"));
        let members: Vec<String> = (0..30).map(|i| format!("m{i}")).collect();
        seed(&mut side, &["SADD", &x], &members).await;
        admin_cmd(&mut side, &["SADD", &y, "m1", "m2", "other"]).await;

        let union = run(&a, &format!(r#"["SUNION","{x}","{y}"]"#), 10).await;
        let inter = ok(&a, flavor, &format!(r#"["SINTER","{x}","{y}"]"#), 10).await;
        let diff = ok(&a, flavor, &format!(r#"["SDIFF","{y}","{x}"]"#), 10).await;
        let big_diff = run(&a, &format!(r#"["SDIFF","{x}","{y}"]"#), 10).await;
        delete_keys(&mut side, &[&x, &y]).await;

        match union {
            Err(ExecError::Forbidden(reason)) => {
                assert!(
                    reason.contains("`SUNION`") && reason.contains("33"),
                    "{reason}"
                );
            }
            other => panic!("{}: SUNION past the limit: {other:?}", flavor.name()),
        }
        assert!(
            matches!(big_diff, Err(ExecError::Forbidden(_))),
            "{big_diff:?}"
        );
        let mut inter = texts(&inter, 0);
        inter.sort();
        assert_eq!(
            inter,
            ["m1", "m2"],
            "min(SCARD) = 3 fits: {}",
            flavor.name()
        );
        assert_eq!(texts(&diff, 0), ["other"]);
    }
}

/// Forty members of a megabyte are few and still no answer: weighed by the
/// memory their set takes, they are refused before any is sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn set_algebra_past_the_byte_budget_is_refused() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (heavy, light) = (unique_key("sheavy"), unique_key("slight"));
        let value = "x".repeat(1_000_000);
        for n in 0..40 {
            admin_cmd(&mut side, &["SADD", &heavy, &format!("{n}{value}")]).await;
        }
        admin_cmd(&mut side, &["SADD", &light, "a", "b"]).await;
        // Twice these are past the budget, and once they are not; more than
        // the heavy ones, and lighter.
        let (half, many) = (unique_key("shalf"), unique_key("smany"));
        for n in 0..20 {
            admin_cmd(&mut side, &["SADD", &half, &format!("{n}{value}")]).await;
        }
        let members: Vec<String> = (0..60).map(|n| n.to_string()).collect();
        seed(&mut side, &["SADD", &many], &members).await;

        let algebra = async |name: &str, x: &str, y: &str| {
            run(&a, &format!(r#"["{name}","{x}","{y}"]"#), 1_000).await
        };
        let refused = [
            ("SUNION", algebra("SUNION", &light, &heavy).await),
            ("SINTER", algebra("SINTER", &heavy, &heavy).await),
            ("SDIFF", algebra("SDIFF", &heavy, &light).await),
        ];
        // Bounded by the light one.
        let inter = algebra("SINTER", &heavy, &light).await;
        let diff = algebra("SDIFF", &light, &heavy).await;
        let fewer_but_heavy = algebra("SINTER", &heavy, &many).await;
        let twice = algebra("SUNION", &half, &half).await;
        delete_keys(&mut side, &[&heavy, &light, &half, &many]).await;

        for (name, result) in refused {
            let what = format!("{}: {name}", flavor.name());
            match result {
                Err(ExecError::Forbidden(why)) => {
                    assert!(why.contains("32 MiB") && why.contains("SSCAN"), "{why}");
                }
                other => panic!("{what}: {:?}", other.map(|answer| answer.rows.len())),
            }
        }
        assert!(inter.expect("the light set bounds it").rows.is_empty());
        assert_eq!(diff.expect("the light set bounds it").rows.len(), 2);
        let none = fewer_but_heavy.expect("the lightest set bounds it");
        assert!(none.rows.is_empty());
        assert_eq!(twice.expect("one set, named twice").rows.len(), 20);
    }
}

/// What fits beside a value past the byte budget is read; the value itself is
/// not (refused: `redis_bounded_real_db.rs`). `SETRANGE` builds the
/// 32 MiB + 1 string server-side in one command.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_value_past_the_byte_budget_is_not_fetched() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (big, small, h) = (unique_key("big"), unique_key("small"), unique_key("bigh"));
        admin_cmd(
            &mut side,
            &["SETRANGE", &big, &MAX_RESULT_BYTES.to_string(), "x"],
        )
        .await;
        admin_cmd(&mut side, &["SET", &small, "tiny"]).await;

        let slice = ok(&a, flavor, &format!(r#"["GETRANGE","{big}",-1,-1]"#), 10).await;
        let mget = ok(
            &a,
            flavor,
            &format!(r#"["MGET","{small}","{big}","{small}"]"#),
            10,
        )
        .await;
        let strlen = ok(&a, flavor, &format!(r#"["STRLEN","{big}"]"#), 10).await;
        let hget = ok(&a, flavor, &format!(r#"["HGET","{h}","f"]"#), 10).await;
        delete_keys(&mut side, &[&big, &small]).await;

        assert_eq!(
            slice.rows,
            vec![vec![json!("x")]],
            "a small slice of it reads"
        );
        assert_eq!(
            mget.rows,
            vec![vec![json!("tiny")]],
            "only the prefix that fits"
        );
        assert!(mget.truncated);
        assert_eq!(strlen.rows, vec![vec![json!(MAX_RESULT_BYTES + 1)]]);
        assert_eq!(hget.rows, vec![vec![Value::Null]], "a missing hash is nil");
    }
}

/// Server-side evidence, not just the shaped rows: the native unbounded
/// command is never sent. `HGETALL`/`SMEMBERS` become cursor scans, and a
/// value past the byte budget gets a `STRLEN` but never a `GET`. Serial: the
/// counters are server-wide.
#[tokio::test]
#[serial_test::serial(world, redis)]
async fn the_server_is_never_asked_for_an_unbounded_reply() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (h, set, big) = (unique_key("ch"), unique_key("cs"), unique_key("cbig"));
        let fields: Vec<String> = (0..600)
            .flat_map(|i| [format!("f{i}"), "v".to_string()])
            .collect();
        seed(&mut side, &["HSET", &h], &fields).await;
        let members: Vec<String> = (0..600).map(|i| format!("m{i}")).collect();
        seed(&mut side, &["SADD", &set], &members).await;
        admin_cmd(
            &mut side,
            &["SETRANGE", &big, &MAX_RESULT_BYTES.to_string(), "x"],
        )
        .await;

        let before = [
            calls(&mut side, "hgetall").await,
            calls(&mut side, "smembers").await,
            calls(&mut side, "get").await,
            calls(&mut side, "hscan").await,
            calls(&mut side, "sscan").await,
            calls(&mut side, "strlen").await,
        ];
        ok(&a, flavor, &format!(r#"["HGETALL","{h}"]"#), 20).await;
        ok(&a, flavor, &format!(r#"["SMEMBERS","{set}"]"#), 20).await;
        let get = run(&a, &format!(r#"["GET","{big}"]"#), 20).await;
        let after = [
            calls(&mut side, "hgetall").await,
            calls(&mut side, "smembers").await,
            calls(&mut side, "get").await,
            calls(&mut side, "hscan").await,
            calls(&mut side, "sscan").await,
            calls(&mut side, "strlen").await,
        ];
        delete_keys(&mut side, &[&h, &set, &big]).await;

        let name = flavor.name();
        assert_eq!(after[0], before[0], "{name}: HGETALL was sent");
        assert_eq!(after[1], before[1], "{name}: SMEMBERS was sent");
        assert_eq!(after[2], before[2], "{name}: a GET was sent");
        assert!(after[3] > before[3], "{name}: no HSCAN");
        assert!(after[4] > before[4], "{name}: no SSCAN");
        assert!(after[5] > before[5], "{name}: no STRLEN precheck");
        assert!(matches!(get, Err(ExecError::Forbidden(_))), "{name}");
        large_elements_are_not_read_past_the_byte_budget(flavor).await;
        values_behind_an_empty_page_are_weighed_first(flavor).await;
    }
}

/// A missing key is `null`, an empty string is `""`, and a key of another
/// type is an error.
#[tokio::test]
#[serial_test::parallel(world)]
async fn get_tells_every_value_apart() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let [small, empty, list] = ["small", "empty", "list"].map(unique_key);
        admin_cmd(&mut side, &["SET", &small, "caf\u{e9}"]).await;
        admin_cmd(&mut side, &["SET", &empty, ""]).await;
        admin_cmd(&mut side, &["RPUSH", &list, "a"]).await;

        let get = async |key: &str| run(&a, &format!(r#"["GET","{key}"]"#), 10).await;
        let missing = get(&format!("{small}:none")).await;
        let present = (get(&small).await, get(&empty).await);
        let wrong_type = get(&list).await;
        delete_keys(&mut side, &[&small, &empty, &list]).await;

        let name = flavor.name();
        assert_eq!(missing.expect(name).rows, [[Value::Null]], "{name}");
        assert_eq!(present.0.expect(name).rows, [[json!("caf\u{e9}")]]);
        assert_eq!(present.1.expect(name).rows, [[json!("")]], "{name}");
        let Err(ExecError::Rejected(rejection)) = wrong_type else {
            panic!("{name}: GET of a list: {wrong_type:?}");
        };
        assert_eq!(rejection.sqlstate(), "WRONGTYPE", "{name}");
        assert!(
            rejection.hint().is_some_and(|hint| hint.contains("TYPE")),
            "{name}: {rejection:?}"
        );
    }
}

/// Bytes the server has sent since it started, to every client.
async fn sent_bytes(side: &mut redis::aio::MultiplexedConnection) -> usize {
    let info = match admin_cmd(side, &["INFO", "stats"]).await {
        redis::Value::BulkString(bytes) => String::from_utf8(bytes).expect("UTF-8 INFO"),
        redis::Value::VerbatimString { text, .. } => text,
        other => panic!("INFO: {other:?}"),
    };
    info.lines()
        .find_map(|line| line.strip_prefix("total_net_output_bytes:"))
        .and_then(|n| n.trim().parse().ok())
        .expect("total_net_output_bytes")
}

/// An `HSCAN` whose first step matched nothing goes on to search, and may come
/// to values of any weight: 90 MB of them here, in one step of a thousand.
/// Only a serial test may call this, as the next one.
async fn values_behind_an_empty_page_are_weighed_first(flavor: Flavor) {
    let name = flavor.name();
    let a = adapter(flavor, PoolSizing::default()).await;
    let mut side = admin(flavor).await;
    let hash = unique_key("behind");
    let value = "x".repeat(300_000);
    for n in 0..300_u32 {
        let letter = char::from_u32('a' as u32 + n % 26).expect("a letter");
        let field = format!("{letter}{n}");
        admin_cmd(&mut side, &["HSET", &hash, &field, &value]).await;
    }
    // A pattern that leaves out whatever the first step comes to.
    let first = admin_cmd(&mut side, &["HSCAN", &hash, "0", "COUNT", "1"]).await;
    let (_, first): (String, Vec<(String, redis::Value)>) =
        redis::from_redis_value(first).expect("a page");
    let mut letters: Vec<&str> = first.iter().map(|(field, _)| &field[..1]).collect();
    letters.sort_unstable();
    letters.dedup();
    let argv = format!(
        r#"["HSCAN","{hash}","0","MATCH","[^{}]*","COUNT","1"]"#,
        letters.concat()
    );

    let before = sent_bytes(&mut side).await;
    let page = run(&a, &argv, 1_000).await;
    let sent = sent_bytes(&mut side).await - before;
    delete_keys(&mut side, &[&hash]).await;

    let page = page.unwrap_or_else(|err| panic!("{name}: {err:?}"));
    assert!(!page.truncated, "{name}");
    assert!(
        !texts(&page, 1).concat().is_empty(),
        "{name}: nothing found"
    );
    assert!(
        sent < 2 * MAX_RESULT_BYTES,
        "{name}: {} MB sent for a 32 MiB result, {letters:?} left out",
        sent / 1_000_000
    );
}

/// Two thousand elements of 100 KB fit the row limit and are 200 MB: whatever
/// holds them is not read past what the result can hold, whole or by the page.
/// The byte counter is server-wide, so only a serial test may call this.
async fn large_elements_are_not_read_past_the_byte_budget(flavor: Flavor) {
    const ELEMENTS: usize = 2_000;
    const EACH: usize = 100_000;
    let name = flavor.name();
    let a = adapter(flavor, PoolSizing::default()).await;
    let mut side = admin(flavor).await;
    let value = "x".repeat(EACH);
    for (write, read, rest) in [
        ("RPUSH", "LRANGE", r#",0,-1"#),
        ("HSET", "HGETALL", ""),
        ("SADD", "SSCAN", r#","0""#),
        ("ZADD", "ZSCAN", r#","0""#),
    ] {
        let key = unique_key("heavy");
        for chunk in (0..ELEMENTS).collect::<Vec<_>>().chunks(50) {
            let mut cmd = redis::cmd(write);
            cmd.arg(&key);
            for n in chunk {
                // The field of a hash, the score of a sorted set.
                if matches!(write, "HSET" | "ZADD") {
                    cmd.arg(n);
                }
                cmd.arg(format!("{n}{value}"));
            }
            cmd.exec_async(&mut side).await.expect("seed");
        }
        let argv = format!(r#"["{read}","{key}"{rest}]"#);
        let before = sent_bytes(&mut side).await;
        let result = run(&a, &argv, 5_000).await;
        let sent = sent_bytes(&mut side).await - before;
        delete_keys(&mut side, &[&key]).await;

        let result = result.unwrap_or_else(|err| panic!("{name}: {read}: {err:?}"));
        // What a page leaves out is behind its cursor.
        let paged = read.ends_with("SCAN");
        assert_eq!(result.truncated, !paged, "{name}: {read}");
        assert!(
            result.rows.len() > if paged { 50 } else { 250 },
            "{name}: {read}: {} rows",
            result.rows.len()
        );
        assert!(
            sent < 2 * MAX_RESULT_BYTES,
            "{name}: {read}: {} MB sent for a 32 MiB result",
            sent / 1_000_000
        );
    }
}
