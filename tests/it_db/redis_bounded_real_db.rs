//! Every allowlisted range and count is bounded at the source, against
//! Redis AND Dragonfly: ranges and counts are cut to `row_limit + 1`
//! server-side and whole-collection reads are cursor loops. Set algebra and
//! value sizes: `redis_bounded_values_real_db.rs`.

use std::time::{Duration, Instant};

use crate::common::redis_target::{
    Flavor, adapter, admin, admin_cmd, database, delete_keys, ok, run, seed,
    seed_padded_hash_field, server, texts, unique_key,
};
use db_mcp_gateway::config::{Database, Password};
use db_mcp_gateway::exec::{
    ExecError, ExecResult, MAX_RESULT_BYTES, PoolSizing, RedisAdapter, RejectionKind,
};
use redis::aio::MultiplexedConnection;
use serde_json::json;

/// `SRANDMEMBER k -2000000000` on a one-member set would make the server
/// build a two-billion-element reply; clamped, it is `cap` repeats, at once.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_huge_random_count_is_clamped_keeping_its_sign() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let s = unique_key("rand");
        admin_cmd(&mut side, &["SADD", &s, "only"]).await;
        let started = Instant::now();
        let repeats = ok(
            &a,
            flavor,
            &format!(r#"["SRANDMEMBER","{s}","-2000000000"]"#),
            5,
        )
        .await;
        let distinct = ok(
            &a,
            flavor,
            &format!(r#"["SRANDMEMBER","{s}","2000000000"]"#),
            5,
        )
        .await;
        delete_keys(&mut side, &[&s]).await;

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{}",
            flavor.name()
        );
        assert_eq!(repeats.rows.len(), 5, "{}", flavor.name());
        assert!(repeats.truncated, "negative count: repeats past the cap");
        assert!(repeats.rows.iter().all(|r| r[0] == json!("only")));
        assert_eq!(
            distinct.rows,
            vec![vec![json!("only")]],
            "{}",
            flavor.name()
        );
        assert!(!distinct.truncated);
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn list_and_index_ranges_are_cut_at_the_source() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (l, z) = (unique_key("long"), unique_key("zlong"));
        let items: Vec<String> = (0..2_000).map(|i| i.to_string()).collect();
        seed(&mut side, &["RPUSH", &l], &items).await;
        let scored: Vec<String> = (0..2_000)
            .flat_map(|i| [i.to_string(), format!("m{i}")])
            .collect();
        seed(&mut side, &["ZADD", &z], &scored).await;

        let all = ok(&a, flavor, &format!(r#"["LRANGE","{l}",0,-1]"#), 10).await;
        let tail = ok(&a, flavor, &format!(r#"["LRANGE","{l}",-3,-1]"#), 10).await;
        let top = ok(
            &a,
            flavor,
            &format!(r#"["ZREVRANGE","{z}",0,-1,"WITHSCORES"]"#),
            3,
        )
        .await;
        let rev = ok(&a, flavor, &format!(r#"["ZRANGE","{z}",0,-1,"REV"]"#), 2).await;
        delete_keys(&mut side, &[&l, &z]).await;

        let first_ten: Vec<String> = (0..10).map(|i| i.to_string()).collect();
        assert_eq!(texts(&all, 0), first_ten, "{}", flavor.name());
        assert!(all.truncated);
        assert_eq!(
            texts(&tail, 0),
            ["1997", "1998", "1999"],
            "{}",
            flavor.name()
        );
        assert!(!tail.truncated);
        assert_eq!(top.columns, ["member", "score"]);
        assert_eq!(
            texts(&top, 0),
            ["m1999", "m1998", "m1997"],
            "{}",
            flavor.name()
        );
        assert!(top.truncated);
        assert_eq!(texts(&rev, 0), ["m1999", "m1998"], "{}", flavor.name());
    }
}

#[tokio::test]
#[serial_test::parallel(world)]
async fn score_lex_and_stream_ranges_get_a_limit() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (z, s) = (unique_key("zscore"), unique_key("stream"));
        let scored: Vec<String> = (0..50)
            .flat_map(|i| [i.to_string(), format!("m{i:02}")])
            .collect();
        seed(&mut side, &["ZADD", &z], &scored).await;
        for i in 1..=30 {
            admin_cmd(
                &mut side,
                &["XADD", &s, &format!("{i}-0"), "n", &i.to_string()],
            )
            .await;
        }
        let by_score = format!(r#"["ZRANGE","{z}","-inf","+inf","BYSCORE","WITHSCORES"]"#);
        let by_score = ok(&a, flavor, &by_score, 5).await;
        let all_limit = format!(r#"["ZRANGEBYSCORE","{z}","-inf","+inf","LIMIT",0,-1]"#);
        let all_limit = ok(&a, flavor, &all_limit, 5).await;
        let small_limit = format!(r#"["ZRANGEBYSCORE","{z}","-inf","+inf","LIMIT",10,2]"#);
        let small_limit = ok(&a, flavor, &small_limit, 5).await;
        let stream = ok(&a, flavor, &format!(r#"["XRANGE","{s}","-","+"]"#), 5).await;
        delete_keys(&mut side, &[&z, &s]).await;

        assert_eq!(
            texts(&by_score, 0),
            ["m00", "m01", "m02", "m03", "m04"],
            "{}",
            flavor.name()
        );
        assert!(by_score.truncated);
        assert_eq!(all_limit.rows.len(), 5);
        assert!(all_limit.truncated, "LIMIT 0 -1 (all) is clamped");
        assert_eq!(
            texts(&small_limit, 0),
            ["m10", "m11"],
            "a smaller LIMIT is kept"
        );
        assert!(!small_limit.truncated);
        assert_eq!(stream.rows.len(), 5, "{}", flavor.name());
        assert!(stream.truncated);
        assert_eq!(stream.rows[0][0], json!("1-0"));
    }
}

/// Past the listpack threshold `HSCAN`/`SSCAN` page; the loop stops at the
/// cap with distinct items, and a small collection still comes back whole.
#[tokio::test]
#[serial_test::parallel(world)]
async fn whole_collection_reads_stop_at_the_row_limit() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (h, set, small) = (
            unique_key("bighash"),
            unique_key("bigset"),
            unique_key("small"),
        );
        let fields: Vec<String> = (0..1_500)
            .flat_map(|i| [format!("f{i}"), format!("v{i}")])
            .collect();
        seed(&mut side, &["HSET", &h], &fields).await;
        let members: Vec<String> = (0..1_500).map(|i| format!("m{i}")).collect();
        seed(&mut side, &["SADD", &set], &members).await;
        admin_cmd(&mut side, &["HSET", &small, "a", "1", "b", "2"]).await;

        let hgetall = ok(&a, flavor, &format!(r#"["HGETALL","{h}"]"#), 100).await;
        let hkeys = ok(&a, flavor, &format!(r#"["HKEYS","{h}"]"#), 7).await;
        let hvals = ok(&a, flavor, &format!(r#"["HVALS","{h}"]"#), 7).await;
        let smembers = ok(&a, flavor, &format!(r#"["SMEMBERS","{set}"]"#), 50).await;
        let whole = ok(&a, flavor, &format!(r#"["HGETALL","{small}"]"#), 100).await;
        let missing = ok(&a, flavor, &format!(r#"["SMEMBERS","{small}:none"]"#), 100).await;
        delete_keys(&mut side, &[&h, &set, &small]).await;

        assert_eq!(hgetall.columns, ["field", "value"], "{}", flavor.name());
        assert_eq!(hgetall.rows.len(), 100);
        assert!(hgetall.truncated);
        for row in &hgetall.rows {
            let field = row[0].as_str().expect("field");
            assert_eq!(
                row[1],
                json!(format!("v{}", &field[1..])),
                "pairs stay paired"
            );
        }
        let mut distinct = texts(&hgetall, 0);
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 100, "no repeats");
        assert_eq!(
            (hkeys.columns.clone(), hkeys.rows.len(), hkeys.truncated),
            (vec!["value".to_string()], 7, true)
        );
        assert!(texts(&hkeys, 0).iter().all(|f| f.starts_with('f')));
        assert!(texts(&hvals, 0).iter().all(|v| v.starts_with('v')));
        assert_eq!(smembers.rows.len(), 50);
        assert!(smembers.truncated);
        let mut pairs = whole.rows.clone();
        pairs.sort_by_key(|r| r[0].to_string());
        assert_eq!(
            pairs,
            vec![vec![json!("a"), json!("1")], vec![json!("b"), json!("2")]]
        );
        assert!(!whole.truncated);
        assert!(missing.rows.is_empty() && !missing.truncated);
    }
}

/// Dragonfly reads a padded number that Redis refuses. The gateway cannot
/// bound what it cannot read, so neither server is sent one.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_padded_number_never_reaches_a_server() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (l, z) = (unique_key("padlist"), unique_key("padz"));
        admin_cmd(&mut side, &["RPUSH", &l, "a", "b", "c"]).await;
        admin_cmd(&mut side, &["ZADD", &z, "1", "a", "2", "b"]).await;
        let mut results = Vec::new();
        for argv in [
            format!(r#"["LRANGE","{l}","0"," 2"]"#),
            format!(r#"["LRANGE","{l}"," 0","-1"]"#),
            format!(r#"["ZRANGEBYSCORE","{z}","-inf","+inf","LIMIT","0"," -1"]"#),
        ] {
            let result = run(&a, &argv, 10).await;
            results.push((argv, result));
        }
        delete_keys(&mut side, &[&l, &z]).await;
        for (argv, result) in results {
            assert!(
                matches!(&result, Err(ExecError::Forbidden(why)) if why.contains("plain integer")),
                "{}: {argv}: {result:?}",
                flavor.name()
            );
        }
    }
}

/// A range may start at the last index there is. Redis has nothing there;
/// Dragonfly may refuse the number, and then so does the gateway.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_range_from_the_last_possible_index_is_the_servers_to_answer() {
    const LAST: &str = "9223372036854775807";
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (l, z) = (unique_key("last"), unique_key("zlast"));
        admin_cmd(&mut side, &["RPUSH", &l, "a", "b"]).await;
        admin_cmd(&mut side, &["ZADD", &z, "1", "a", "2", "b"]).await;
        let mut answers = Vec::new();
        for (command, key) in [("LRANGE", &l), ("ZRANGE", &z), ("ZREVRANGE", &z)] {
            for stop in ["-1", LAST] {
                let argv = [key.as_str(), LAST, stop];
                let own: Result<Vec<String>, _> =
                    redis::cmd(command).arg(&argv).query_async(&mut side).await;
                let argv = format!(r#"["{command}","{key}","{LAST}","{stop}"]"#);
                let result = run(&a, &argv, 10).await;
                answers.push((argv, own, result));
            }
        }
        delete_keys(&mut side, &[&l, &z]).await;
        for (argv, own, result) in answers {
            match (own, result) {
                (Ok(own), Ok(result)) => assert!(
                    own.is_empty() && result.rows.is_empty() && !result.truncated,
                    "{}: {argv}: {own:?}, {result:?}",
                    flavor.name()
                ),
                (Err(_), Err(ExecError::Rejected(_))) if matches!(flavor, Flavor::Dragonfly) => {}
                other => panic!("{}: {argv}: {other:?}", flavor.name()),
            }
        }
    }
}

/// The first `UNWEIGHED` elements and the rest are one range: nothing is
/// missing or repeated where the two reads meet, from either end.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_range_past_the_first_read_is_whole() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let (l, z, s) = (
            unique_key("whole"),
            unique_key("zwhole"),
            unique_key("swhole"),
        );
        let items: Vec<String> = (0..350).map(|i| i.to_string()).collect();
        seed(&mut side, &["RPUSH", &l], &items).await;
        let scored: Vec<String> = (0..350)
            .flat_map(|i| [i.to_string(), format!("m{i:03}")])
            .collect();
        seed(&mut side, &["ZADD", &z], &scored).await;
        for i in 1..=150 {
            admin_cmd(&mut side, &["XADD", &s, &format!("{i}-0"), "n", "v"]).await;
        }
        let range = async |argv: String, limit| ok(&a, flavor, &argv, limit).await;
        let all = range(format!(r#"["LRANGE","{l}",0,-1]"#), 1_000).await;
        let tail = range(format!(r#"["LRANGE","{l}",-120,-1]"#), 1_000).await;
        // A tail longer than the list is the list.
        let past = range(format!(r#"["LRANGE","{l}",-400,-1]"#), 1_000).await;
        let but_one = range(format!(r#"["LRANGE","{l}",0,-2]"#), 1_000).await;
        let exact = range(format!(r#"["LRANGE","{l}",0,99]"#), 1_000).await;
        let scores = range(
            format!(r#"["ZRANGEBYSCORE","{z}","-inf","+inf","WITHSCORES","LIMIT",0,200]"#),
            1_000,
        )
        .await;
        let stream = range(format!(r#"["XRANGE","{s}","-","+"]"#), 1_000).await;
        let cut = range(format!(r#"["LRANGE","{l}",0,-1]"#), 200).await;
        delete_keys(&mut side, &[&l, &z, &s]).await;

        let name = flavor.name();
        assert_eq!(texts(&all, 0), items, "{name}");
        assert_eq!(texts(&tail, 0), items[230..], "{name}");
        assert_eq!(texts(&past, 0), items, "{name}");
        assert_eq!(texts(&but_one, 0), items[..349], "{name}");
        assert_eq!(texts(&exact, 0), items[..100], "{name}");
        assert_eq!(scores.rows.len(), 200, "{name}");
        assert_eq!(scores.rows[199][0], json!("m199"), "{name}");
        assert_eq!(stream.rows.len(), 150, "{name}");
        for whole in [&all, &tail, &past, &but_one, &exact, &scores, &stream] {
            assert!(!whole.truncated, "{name}");
        }
        assert_eq!((cut.rows.len(), cut.truncated), (200, true), "{name}");
    }
}

/// Follow `next_cursor` to the end, `row_limit` rows a call: the rows without
/// their cursor, and the calls it took.
async fn page_through(
    a: &RedisAdapter,
    flavor: Flavor,
    row_limit: u32,
    argv: impl Fn(&str) -> String,
) -> (Vec<Vec<String>>, usize) {
    let (mut seen, mut calls, mut cursor) = (Vec::new(), 0, "0".to_string());
    loop {
        let sql = argv(&cursor);
        let page = run(a, &sql, row_limit).await.unwrap_or_else(|err| {
            panic!(
                "{}: page walk failed on call {}: {err:?}",
                flavor.name(),
                calls + 1
            )
        });
        calls += 1;
        let name = flavor.name();
        assert!(calls < 10_000, "{name}: the scan never ends");
        assert!(!page.truncated, "{name}: rows were dropped by {sql}");
        assert!(page.rows.len() <= row_limit as usize, "{name}: {sql}");
        // An empty page is a cursor and nulls.
        seen.extend(page.rows.iter().filter_map(|row| {
            let cells = row[1..].iter();
            cells
                .map(|cell| cell.as_str().map(str::to_owned))
                .collect::<Option<Vec<_>>>()
        }));
        cursor = page.rows[0][0].as_str().expect("a cursor").to_owned();
        if cursor == "0" {
            return (seen, calls);
        }
    }
}

/// The same `size` names as a set, a hash, a sorted set and keys, so every
/// command of the `SCAN` family has them to find. The nth name has the value
/// `vn` in the hash and the score `n` in the sorted set.
struct Scannable {
    /// Leads every name. Fresh each time: where a name lands in a server's
    /// table follows from the name and a seed the server keeps for life, so
    /// the same names would be the same test over and over.
    prefix: String,
    names: Vec<String>,
    collections: [String; 3],
}

impl Scannable {
    async fn seed(side: &mut redis::aio::MultiplexedConnection, size: usize) -> Self {
        let prefix = unique_key("page");
        let names: Vec<String> = (0..size).map(|i| format!("{prefix}:{i:04}")).collect();
        let collections = ["set", "hash", "zset"].map(|kind| format!("{prefix}-{kind}"));
        let [set, hash, zset] = &collections;
        let numbered = || names.iter().cloned().enumerate();
        let valued: Vec<String> = numbered()
            .flat_map(|(n, name)| [name, format!("v{n}")])
            .collect();
        let scored: Vec<String> = numbered()
            .flat_map(|(n, name)| [n.to_string(), name])
            .collect();
        seed(side, &["SADD", set], &names).await;
        seed(side, &["HSET", hash], &valued).await;
        seed(side, &["ZADD", zset], &scored).await;
        seed(side, &["MSET"], &valued).await;
        Self {
            prefix,
            names,
            collections,
        }
    }

    /// Every way to scan for them, `CURSOR` standing for the cursor, and the
    /// row it has to find for each name. Plain `SCAN` walks everyone's keys,
    /// so what it finds is held to the prefix.
    fn scans(&self) -> Vec<(String, Vec<Vec<String>>)> {
        let prefix = &self.prefix;
        let rows = |beside: Option<&str>| -> Vec<Vec<String>> {
            let names = self.names.iter().enumerate();
            names
                .map(|(n, name)| {
                    let beside = beside.map(|kind| format!("{kind}{n}"));
                    [Some(name.clone()), beside].into_iter().flatten().collect()
                })
                .collect()
        };
        let mut scans = vec![
            (r#"["SCAN","CURSOR"]"#.to_owned(), rows(None)),
            (
                format!(r#"["SCAN","CURSOR","MATCH","{prefix}:*"]"#),
                rows(None),
            ),
        ];
        let commands = [("SSCAN", None), ("HSCAN", Some("v")), ("ZSCAN", Some(""))];
        for ((command, beside), key) in commands.into_iter().zip(&self.collections) {
            for options in [String::new(), format!(r#","MATCH","{prefix}:*""#)] {
                let scan = format!(r#"["{command}","{key}","CURSOR"{options}]"#);
                scans.push((scan, rows(beside)));
            }
        }
        scans
    }

    async fn assert_all_found(&self, a: &RedisAdapter, flavor: Flavor, row_limit: u32) {
        for (scan, expected) in self.scans() {
            let (mut seen, _) = page_through(a, flavor, row_limit, |cursor| {
                scan.replace("CURSOR", cursor)
            })
            .await;
            seen.retain(|row| row[0].starts_with(&format!("{}:", self.prefix)));
            seen.sort();
            seen.dedup();
            let missing: Vec<_> = expected.iter().filter(|row| !seen.contains(row)).collect();
            assert!(
                missing.is_empty() && seen.len() == expected.len(),
                "{}: {scan}, {row_limit} rows a page: {} of {} lost: {missing:.100?}",
                flavor.name(),
                missing.len(),
                expected.len(),
            );
        }
    }

    async fn delete(&self, side: &mut redis::aio::MultiplexedConnection) {
        for chunk in self.names.chunks(500) {
            let keys: Vec<&str> = chunk.iter().map(String::as_str).collect();
            delete_keys(side, &keys).await;
        }
        delete_keys(side, &self.collections.each_ref().map(String::as_str)).await;
    }
}

/// What a page has no room for is on the next one, for every command of the
/// family. The end of a scan with a `MATCH` is the hard part: any `COUNT`
/// above the number of rows left brings all of them again.
#[tokio::test]
#[serial_test::parallel(world)]
async fn paging_under_a_small_row_limit_finds_every_member() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let data = Scannable::seed(&mut side, 3_000).await;
        data.assert_all_found(&a, flavor, 50).await;
        data.delete(&mut side).await;
    }
}

/// One step of a scan that holds more rows than a page may, at `COUNT 1`
/// too: a bucket with two names in it under a limit of one, and a small
/// collection, which Redis hands over whole.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_step_larger_than_the_page_is_given_out_in_parts() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        for size in [60, 200] {
            let data = Scannable::seed(&mut side, size).await;
            for row_limit in [1, 7] {
                data.assert_all_found(&a, flavor, row_limit).await;
            }
            data.delete(&mut side).await;
        }
    }
}

/// Between two pages of one step the set outgrows its small encoding: what
/// was in it all along is still found, whatever joins or leaves.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_collection_that_changes_between_pages_loses_nothing() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let set = unique_key("changing");
        let names = |from: usize, to: usize| -> Vec<String> {
            (from..to).map(|i| format!("{set}:{i:04}")).collect()
        };
        seed(&mut side, &["SADD", &set], &names(0, 60)).await;

        let argv = |cursor: &str| format!(r#"["SSCAN","{set}","{cursor}"]"#);
        let first = ok(&a, flavor, &argv("0"), 10).await;
        let mut seen = texts(&first, 1);
        let mut cursor = texts(&first, 0)[0].clone();
        seed(&mut side, &["SADD", &set], &names(100, 2_100)).await;
        seed(&mut side, &["SREM", &set], &names(50, 60)).await;
        while cursor != "0" {
            let page = ok(&a, flavor, &argv(&cursor), 10).await;
            assert!(!page.truncated, "{}", flavor.name());
            seen.extend(texts(&page, 1));
            cursor.clone_from(&texts(&page, 0)[0]);
        }
        delete_keys(&mut side, &[&set]).await;

        for name in names(0, 50) {
            assert!(seen.contains(&name), "{}: {name} was lost", flavor.name());
        }
    }
}

/// Rows past the byte budget are the next page's too, and a value no answer
/// can hold is an error, never a gap.
#[tokio::test]
#[serial_test::parallel(world)]
async fn heavy_values_are_paged_not_dropped() {
    const MIB: usize = 1024 * 1024;
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let h = unique_key("heavy");
        let names: Vec<String> = (0..45).map(|i| format!("f{i:02}")).collect();
        for name in &names {
            seed_padded_hash_field(&mut side, flavor, &h, name, name, MIB).await;
        }
        let argv = format!(r#"["HSCAN","{h}","CURSOR"]"#);
        let (mut seen, calls) =
            page_through(&a, flavor, 1_000, |cursor| argv.replace("CURSOR", cursor)).await;
        seen.sort();
        seen.dedup();

        let name = flavor.name();
        let fields: Vec<&String> = seen.iter().map(|row| &row[0]).collect();
        assert_eq!(fields, names.iter().collect::<Vec<_>>(), "{name}");
        for row in &seen {
            assert!(row[1].starts_with(&row[0]), "{name}: the value of another");
            let padding = &row[1].as_bytes()[row[0].len()..];
            assert_eq!(padding.len(), MIB, "{name}: shortened value");
            assert!(
                padding.iter().all(|&byte| byte == b'x'),
                "{name}: changed value"
            );
        }
        assert!(calls >= 2, "{name}: 45 MiB in one answer");
        drop(seen);

        admin_cmd(&mut side, &["DEL", &h]).await;
        seed_padded_hash_field(&mut side, flavor, &h, "giant", "", 33 * MIB).await;
        let refused = run(&a, &argv.replace("CURSOR", "0"), 1_000).await;
        delete_keys(&mut side, &[&h]).await;
        assert!(
            matches!(&refused, Err(ExecError::Forbidden(why)) if why.contains("too large")),
            "{name}: giant-value refusal: {:?}",
            refused.map(|page| page.rows.len())
        );
    }
}

/// A `MATCH` that fits one member of twenty thousand: found by the first
/// call, not after twenty empty pages.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_sparse_match_is_found_in_one_call() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let set = unique_key("sparse");
        let mut members: Vec<String> = (0..20_000).map(|i| format!("m{i}")).collect();
        members.push("needle".to_string());
        seed(&mut side, &["SADD", &set], &members).await;

        let argv = format!(r#"["SSCAN","{set}","0","MATCH","needle*"]"#);
        let page = ok(&a, flavor, &argv, 100).await;
        let nothing = format!(r#"["SSCAN","{set}","0","MATCH","absent*"]"#);
        let (nothing, calls) = page_through(&a, flavor, 100, |c| {
            nothing.replace(r#""0""#, &format!(r#""{c}""#))
        })
        .await;
        delete_keys(&mut side, &[&set]).await;

        assert_eq!(texts(&page, 1), ["needle"], "{}", flavor.name());
        assert!(nothing.is_empty(), "{nothing:?}");
        assert!(
            calls < 20,
            "{}: {calls} calls to find nothing",
            flavor.name()
        );
    }
}

/// Why the gateway refused the call.
fn refusal(call: Result<ExecResult, ExecError>) -> String {
    match call {
        Err(ExecError::Forbidden(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

/// `LPOS` stops looking after 100,000 elements. "Not found" on a longer list
/// is not an answer: it is refused with the command that reads on. One the
/// caller bounded, or a list that was read to its end, is an answer.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_position_past_the_search_names_the_range_to_read() {
    for flavor in Flavor::ALL {
        let a = adapter(flavor, PoolSizing::default()).await;
        let mut side = admin(flavor).await;
        let list = unique_key("long");
        let filler = vec!["x".to_string(); 100_000];
        for chunk in filler.chunks(10_000) {
            seed(&mut side, &["RPUSH", &list], chunk).await;
        }
        let missing = format!(r#"["LPOS","{list}","needle"]"#);
        let read_whole = ok(&a, flavor, &missing, 10).await;
        admin_cmd(&mut side, &["RPUSH", &list, "needle"]).await;
        let past = refusal(run(&a, &missing, 10).await);
        let every = format!(r#"["LPOS","{list}","needle","COUNT","0"]"#);
        let every = refusal(run(&a, &every, 10).await);
        let last = format!(r#"["LPOS","{list}","absent","RANK","-1"]"#);
        let last = refusal(run(&a, &last, 10).await);
        // What the refusal says to send does find it.
        let rest = format!(r#"["LRANGE","{list}","100000","-1"]"#);
        let rest = ok(&a, flavor, &rest, 10).await;
        let bounded = format!(r#"["LPOS","{list}","needle","MAXLEN","50"]"#);
        let bounded = ok(&a, flavor, &bounded, 10).await;
        let found = ok(&a, flavor, &format!(r#"["LPOS","{list}","x"]"#), 10).await;
        delete_keys(&mut side, &[&list]).await;

        let name = flavor.name();
        for why in [past, every] {
            assert!(why.contains("this list has 100001"), "{name}: {why}");
            assert!(why.contains("LRANGE 100000 -1"), "{name}: {why}");
        }
        assert!(last.contains("LRANGE 0 -100001"), "{name}: {last}");
        assert_eq!(rest.rows, [[json!("needle")]], "{name}");
        for whole in [read_whole, bounded, found] {
            assert!(!whole.truncated, "{name}: {whole:?}");
        }
    }
}

/// An adapter logged in as an ACL user of its own, which may run what
/// `rules` allow, and that user's name.
async fn adapter_allowed(
    side: &mut MultiplexedConnection,
    flavor: Flavor,
    rules: &[&str],
) -> (RedisAdapter, String) {
    let user = format!("acl_{}", uuid::Uuid::new_v4().simple());
    let password = format!(">{user}");
    let mut argv = vec!["ACL", "SETUSER", &user, "on", &password, "~gw:*", "-@all"];
    argv.extend(rules);
    argv.push("+select");
    admin_cmd(side, &argv).await;
    let role = Database {
        role: user.clone(),
        password: Password::Literal(user.clone().into()),
        ..database()
    };
    let a = RedisAdapter::open(&server(flavor), &role, PoolSizing::default())
        .await
        .expect("client builds");
    (a, user)
}

/// Redis authorizes by command name. Whatever the gateway sends ahead of a
/// command to learn sizes, the data comes only from the command itself: a
/// user that may run every other read is still refused this one.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_command_is_authorized_under_its_own_name() {
    for flavor in Flavor::ALL {
        let mut side = admin(flavor).await;
        let keys = ["string", "hash", "list", "set", "zset", "stream"].map(unique_key);
        let [string, hash, list, set, zset, stream] = keys.each_ref().map(String::as_str);
        for seed in [
            &["SET", string, "a"][..],
            &["HSET", hash, "f", "a"],
            &["RPUSH", list, "a"],
            &["SADD", set, "a"],
            &["ZADD", zset, "1", "a"],
            &["XADD", stream, "1-0", "f", "a"],
        ] {
            admin_cmd(&mut side, seed).await;
        }
        let a = adapter(flavor, PoolSizing::default()).await;

        let own_name = [
            &["GET", string][..],
            &["GETRANGE", string, "0", "-1"],
            &["SUBSTR", string, "0", "-1"],
            &["MGET", string],
            &["HGET", hash, "f"],
            &["HMGET", hash, "f"],
            &["HRANDFIELD", hash, "1"],
            &["HSCAN", hash, "0"],
            &["LRANGE", list, "0", "-1"],
            &["LRANGE", list, "-1", "-1"],
            &["LPOS", list, "a"],
            &["SRANDMEMBER", set],
            &["SSCAN", set, "0"],
            &["SUNION", set],
            &["SINTER", set],
            &["SDIFF", set],
            &["ZRANGE", zset, "0", "-1"],
            &["ZRANGE", zset, "0", "9", "BYSCORE"],
            &["ZREVRANGE", zset, "0", "-1"],
            &["ZRANGEBYSCORE", zset, "0", "9"],
            &["ZREVRANGEBYSCORE", zset, "9", "0"],
            &["ZRANGEBYLEX", zset, "-", "+"],
            &["ZREVRANGEBYLEX", zset, "+", "-"],
            &["ZRANDMEMBER", zset],
            &["ZSCAN", zset, "0"],
            &["XRANGE", stream, "-", "+"],
            &["XREVRANGE", stream, "+", "-"],
            &["SCAN", "0"],
        ];
        // Documented: these are the scan they become.
        let as_a_scan = [
            (&["HGETALL", hash][..], "HSCAN"),
            (&["HKEYS", hash], "HSCAN"),
            (&["HVALS", hash], "HSCAN"),
            (&["SMEMBERS", set], "SSCAN"),
        ];
        let mut wrong = Vec::new();
        let own_name = own_name.into_iter().map(|argv| (argv, argv[0]));
        for (argv, name) in own_name.chain(as_a_scan) {
            let sql = json!(argv).to_string();
            let allowed = run(&a, &sql, 10).await;
            // A user of its own: Dragonfly takes some milliseconds to hold a
            // connection that is already open to a changed rule.
            let rules = ["+@read", &format!("-{}", name.to_lowercase())];
            let (without, user) = adapter_allowed(&mut side, flavor, &rules).await;
            let denied = run(&without, &sql, 10).await;
            admin_cmd(&mut side, &["ACL", "DELUSER", &user]).await;
            if !matches!(&allowed, Ok(answer) if !answer.rows.is_empty()) {
                wrong.push(format!("{sql} allowed: {allowed:?}"));
            }
            if !matches!(&denied, Err(ExecError::Rejected(no)) if no.kind() == RejectionKind::PermissionDenied)
            {
                wrong.push(format!("{sql} without {name}: {denied:?}"));
            }
        }
        delete_keys(&mut side, &keys.each_ref().map(String::as_str)).await;

        assert!(wrong.is_empty(), "{}: {wrong:#?}", flavor.name());
    }
}

/// A value no answer can hold is found out by its length, before the server has
/// said whether the caller may read it. So the answer is an error whoever
/// asks, and tells what the length command did; a user that may not run that
/// one is told nothing.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_value_too_large_for_an_answer_is_refused_whoever_asks() {
    const SIZE: usize = MAX_RESULT_BYTES + 1;
    for flavor in Flavor::ALL {
        let mut side = admin(flavor).await;
        let (string, hash) = (&unique_key("huge"), &unique_key("hugeh"));
        let last = MAX_RESULT_BYTES.to_string();
        admin_cmd(&mut side, &["SETRANGE", string, &last, "x"]).await;
        admin_cmd(&mut side, &["HSET", hash, "f", &"x".repeat(SIZE)]).await;

        let reads = "get getrange substr mget hget hmget".split(' ');
        let (mut no_reads, mut no_lengths) = (vec!["+@read".to_owned()], vec!["+@read".to_owned()]);
        no_reads.extend(reads.map(|command| format!("-{command}")));
        no_lengths.extend(["-strlen", "-hstrlen"].map(str::to_owned));
        let mut roles = Vec::new();
        for rules in [&["+@read".to_owned()][..], &no_reads, &no_lengths] {
            let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
            roles.push(adapter_allowed(&mut side, flavor, &rules).await);
        }

        let mut results = Vec::new();
        for argv in [
            &["GET", string][..],
            &["GETRANGE", string, "0", "-1"],
            &["SUBSTR", string, "0", "-1"],
            &["HGET", hash, "f"],
            &["MGET", string],
            &["HMGET", hash, "f"],
        ] {
            let sql = json!(argv).to_string();
            for (role, (a, _)) in roles.iter().enumerate() {
                results.push((argv[0], role, run(a, &sql, 10).await));
            }
        }
        delete_keys(&mut side, &[string, hash]).await;
        for (_, user) in &roles {
            admin_cmd(&mut side, &["ACL", "DELUSER", user]).await;
        }

        for (command, role, result) in results {
            let what = format!("{}: {command} as role {role}", flavor.name());
            match (role, result) {
                (0 | 1, Err(ExecError::Forbidden(why))) => {
                    assert!(why.contains(&SIZE.to_string()), "{what}: {why}");
                    assert!(why.contains(command), "{what}: {why}");
                }
                (2, Err(ExecError::Rejected(no))) => {
                    assert_eq!(no.kind(), RejectionKind::PermissionDenied, "{what}");
                    assert!(!format!("{no:?}").contains(&SIZE.to_string()), "{what}");
                }
                (_, other) => panic!("{what}: {:?}", other.map(|answer| answer.truncated)),
            }
        }
    }
}

/// The table of config-reference's `+@read` row: a read whose reply a rewrite
/// cannot bound needs the command that tells its size as well, and nothing
/// else. Without it nothing is read.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_read_needs_the_command_that_tells_its_size() {
    for flavor in Flavor::ALL {
        let mut side = admin(flavor).await;
        let keys = ["string", "hash", "list", "set", "zset"].map(unique_key);
        let [string, hash, list, set, zset] = keys.each_ref().map(String::as_str);
        for seed in [
            &["SET", string, "ab"][..],
            &["HSET", hash, "f", "a"],
            &["RPUSH", list, "a", "b"],
            &["SADD", set, "a"],
            &["ZADD", zset, "1", "a", "2", "b"],
        ] {
            admin_cmd(&mut side, seed).await;
        }

        let mut wrong = Vec::new();
        for (argv, sizes) in [
            (&["GET", string][..], &["+strlen"][..]),
            (&["GETRANGE", string, "0", "-1"], &["+strlen"]),
            (&["SUBSTR", string, "0", "-1"], &["+strlen"]),
            (&["MGET", string], &["+strlen"]),
            (&["HGET", hash, "f"], &["+hstrlen"]),
            (&["HMGET", hash, "f"], &["+hstrlen"]),
            (&["LRANGE", list, "0", "-2"], &["+llen"]),
            (&["ZRANGE", zset, "0", "-2"], &["+zcard"]),
            (&["ZREVRANGE", zset, "0", "-2"], &["+zcard"]),
            (&["SUNION", set], &["+scard", "+memory"]),
            (&["SINTER", set], &["+scard", "+memory"]),
            (&["SDIFF", set], &["+scard", "+memory"]),
        ] {
            let sql = json!(argv).to_string();
            let own = format!("+{}", argv[0].to_lowercase());
            for allowed in 0..=sizes.len() {
                let rules = [&[own.as_str()], &sizes[..allowed]].concat();
                let (a, user) = adapter_allowed(&mut side, flavor, &rules).await;
                let answer = run(&a, &sql, 10).await;
                admin_cmd(&mut side, &["ACL", "DELUSER", &user]).await;
                let as_expected = match &answer {
                    Ok(answer) => allowed == sizes.len() && !answer.rows.is_empty(),
                    // Sizes told and the memory not: an agent is told what to
                    // read instead.
                    Err(ExecError::Forbidden(why)) => {
                        allowed == 1 && sizes.len() == 2 && why.contains("SSCAN")
                    }
                    Err(ExecError::Rejected(no)) => {
                        allowed == 0 && no.kind() == RejectionKind::PermissionDenied
                    }
                    Err(_) => false,
                };
                if !as_expected {
                    wrong.push(format!("{sql} with {rules:?}: {answer:?}"));
                }
            }
        }
        delete_keys(&mut side, &keys.each_ref().map(String::as_str)).await;

        assert!(wrong.is_empty(), "{}: {wrong:#?}", flavor.name());
    }
}

/// An ACL user that may run `LPOS` and not `LLEN` is not told that it lacks a
/// permission for a command it never sent.
#[tokio::test]
#[serial_test::parallel(world)]
async fn a_position_without_the_right_to_the_length_says_how_to_ask() {
    for flavor in Flavor::ALL {
        let mut side = admin(flavor).await;
        let list = unique_key("short");
        admin_cmd(&mut side, &["RPUSH", &list, "a", "b"]).await;
        let (a, user) = adapter_allowed(&mut side, flavor, &["+lpos"]).await;

        let found = ok(&a, flavor, &format!(r#"["LPOS","{list}","b"]"#), 10).await;
        let missing = run(&a, &format!(r#"["LPOS","{list}","c"]"#), 10).await;
        let bounded = format!(r#"["LPOS","{list}","c","MAXLEN","100000"]"#);
        let bounded = ok(&a, flavor, &bounded, 10).await;
        delete_keys(&mut side, &[&list]).await;
        admin_cmd(&mut side, &["ACL", "DELUSER", &user]).await;

        let name = flavor.name();
        assert_eq!(found.rows, [[json!(1)]], "{name}");
        let why = refusal(missing);
        assert!(
            why.contains("LLEN") && why.contains("MAXLEN"),
            "{name}: {why}"
        );
        assert_eq!(bounded.rows, [[json!(null)]], "{name}");
    }
}
