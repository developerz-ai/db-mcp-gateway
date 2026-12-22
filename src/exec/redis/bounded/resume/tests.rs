//! Parts of a step under a changing collection. The step itself is played by
//! a list here; what real servers answer is
//! `tests/it_db/redis_bounded_real_db.rs`.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::*;

const LARGE: i64 = i64::MAX;

fn step(names: &BTreeSet<u16>) -> Vec<Reply> {
    names
        .iter()
        .map(|n| Reply::BulkString(n.to_string().into_bytes()))
        .collect()
}

fn names(items: &[Reply]) -> Vec<u16> {
    items
        .iter()
        .map(|item| match item {
            Reply::BulkString(bytes) => std::str::from_utf8(bytes)
                .ok()
                .and_then(|text| text.parse().ok())
                .expect("a name"),
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn only_the_gateways_own_cursor_resumes() {
    let own = "96-00ff00ff00ff00ff-224";
    let resume = Resume::parse(own).expect("a resume cursor");
    assert_eq!(resume.from, "96");
    assert_eq!(resume.to_string(), own);
    for other in [
        "0",
        "18446744073709551615",
        "",
        "-1",
        "-00ff00ff00ff00ff-0",
        "0-ff-0",
        "0-00ff00ff00ff00ff-",
        "0-00ff00ff00ff00ff-0-1",
        "0-+0ff00ff00ff00ff-0",
        "x-00ff00ff00ff00ff-0",
    ] {
        assert_eq!(Resume::parse(other), None, "{other}");
    }
}

/// The hash of a name is part of the cursor's meaning: a release that
/// changed it would skip rows for a scan that is under way.
#[test]
fn a_place_never_changes() {
    let name = |text: &str| [Reply::BulkString(text.as_bytes().to_vec())];
    assert_eq!(place(&name("")), 0xe3b0_c442_98fc_1c14);
    assert_eq!(place(&name("abc")), 0xba78_16bf_8f01_cfea);
}

#[test]
fn a_row_is_never_split_and_one_past_the_bytes_is_told() {
    let text = |length| Reply::BulkString(vec![b'x'; length]);
    let field = |name: &str| Reply::BulkString(name.as_bytes().to_vec());
    let pairs = vec![field("a"), text(1_000), field("b"), text(1_000)];
    let room = Size {
        rows: 10,
        bytes: 2_000,
    };
    let (part, _) = cut("0", "0".into(), pairs.clone(), 2, room).expect("one fits");
    assert_eq!(part.len(), 2, "{part:?}");
    let room = Size {
        rows: 10,
        bytes: 1_000,
    };
    assert!(cut("0", "0".into(), pairs, 2, room).is_none());
}

proptest! {
    /// Members come and go and the table is resized while a caller pages
    /// through one step: whatever was there all along is given out, and a
    /// caller who goes on gets to the end.
    #[test]
    fn what_stays_in_the_collection_is_never_lost(
        start in prop::collection::btree_set(0u16..500, 1..120),
        room in 1i64..20,
        changes in prop::collection::btree_map(0usize..30, (0u16..500, any::<bool>()), 0..12),
        resizes in prop::collection::btree_set(0usize..30, 0..3),
    ) {
        let room = Size { rows: room, bytes: LARGE };
        let mut here = start.clone();
        let mut stayed = start;
        let mut given: BTreeMap<u16, usize> = BTreeMap::new();
        let mut cursor: Option<String> = None;
        let mut next = 8_u32;
        for call in 0.. {
            prop_assert!(call < 1_000, "the scan never ends");
            if let Some((name, add)) = changes.get(&call) {
                if *add { here.insert(*name); } else { here.remove(name); stayed.remove(name); }
            }
            if resizes.contains(&call) { next *= 2; }

            let resumed = cursor.take().map(|c| Resume::parse(&c).expect("its own cursor"));
            let mut items = step(&here);
            if let Some(resume) = resumed {
                prop_assert_eq!(&resume.from, "4");
                items = resume.rest(&next.to_string(), items, 1);
            }
            let whole = Size::of(&items, 1).fits(room);
            let part = if whole { items } else {
                let (part, resume) = cut("4", next.to_string(), items, 1, room).expect("room for one");
                cursor = Some(resume.to_string());
                part
            };
            prop_assert!(i64::try_from(part.len()).unwrap() <= room.rows);
            for name in names(&part) { *given.entry(name).or_default() += 1; }
            if whole { break; }
        }
        for name in &stayed {
            prop_assert!(given.contains_key(name), "{} was lost", name);
        }
        if resizes.is_empty() {
            prop_assert!(given.values().all(|times| *times == 1), "{:?}", given);
        }
    }
}
