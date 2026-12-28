//! Names like one that is not there. A pod went with the rollout that replaced
//! it, a Deployment was named from memory: the answer to a 404 says what the
//! caller may have meant, so that its next call is neither a list nor a guess.

use std::time::Duration;

use crate::config::Constraints;
use crate::exec::answer_memory::Checkpoint;
use crate::exec::k8s::ClusterClient;
use crate::exec::k8s::resource::Resource;
use crate::tools::audit_dispatch::{OutcomeCode, RejectionDetail, Reply, elapsed_ms_since};

use super::call::{Call, Refused, cap};
use super::list::names;

const NAMES_MAX: u32 = 5;
/// The answer is known already: it waits no longer than this for advice, nor
/// past the deadline of the call, which the client keeps.
const BUDGET: Duration = Duration::from_secs(2);
const HINT_NEAR: &str = "nothing by that name exists there; if one of `near_misses` is the object \
                         you meant, call again with its name";
/// Shortest name that says something by standing in another.
const TELLING: usize = 3;

/// One object a call asked for by its name.
#[derive(Debug, Clone, Copy)]
pub(super) struct Named<'n> {
    pub resource: &'static Resource,
    pub namespace: Option<&'n str>,
    pub name: &'n str,
}

impl Call<'_> {
    /// `refused`, with the names like the one asked for where it is a 404. The
    /// grant that covers reading one object of a kind by name covers listing
    /// the kind there, so the caller learns nothing it could not ask for. When
    /// the names cannot be had, for whatever reason, the answer is the 404.
    pub async fn or_near(
        &self,
        mut refused: Refused,
        client: &ClusterClient,
        grant: &Constraints,
        named: Named<'_>,
    ) -> Refused {
        if refused.code != OutcomeCode::NotFound {
            return refused;
        }
        let before = Checkpoint::here();
        let listed = names(client, named.resource, named.namespace);
        let listed = tokio::time::timeout(BUDGET, listed).await;
        // All of it is dropped, or was given up half read.
        before.restore();
        refused.elapsed_ms = Some(elapsed_ms_since(self.started));
        let Ok(Ok(names)) = listed else {
            tracing::debug!(kind = named.resource.kind, "no names to compare with");
            return refused;
        };
        let most = cap(None, NAMES_MAX, grant, NAMES_MAX);
        let near_misses = nearest(named.name, names, most as usize);
        if !near_misses.is_empty() {
            refused.reply = Reply::Rejected(Box::new(RejectionDetail {
                near_misses,
                next_step: Some(HINT_NEAR),
                ..RejectionDetail::default()
            }));
        }
        refused
    }
}

/// Up to `most` of `names` that are like `typed`, nearest first. None at all
/// where `typed` is among them: then something other than the name is missing.
fn nearest(typed: &str, names: Vec<String>, most: usize) -> Vec<String> {
    // The names of all kinds served are lower case.
    let typed = typed.to_ascii_lowercase();
    if names.contains(&typed) {
        return Vec::new();
    }
    let ranked = names.into_iter();
    let mut ranked: Vec<_> = ranked
        .filter_map(|name| Some((distance(&typed, &name)?, name)))
        .collect();
    ranked.sort_unstable();
    ranked.truncate(most);
    ranked.into_iter().map(|(_, name)| name).collect()
}

/// How far `name` is from the one typed, the nearest least; `None` for one
/// that is not like it. A typo comes first. Then names that start with the
/// same words: a pod's ends in what its ReplicaSet and the API server drew, so
/// what it starts with says whose it is. Last, a name that contains the other.
fn distance(typed: &str, name: &str) -> Option<(u8, usize, usize)> {
    // Few letters are a few changes from anything.
    let typos = match typed.len() {
        0 | 1 => 0,
        2..=5 => 1,
        _ => 2,
    };
    let (differing, apart) = (differing(typed, name), typed.len().abs_diff(name.len()));
    if differing <= typos {
        return Some((0, differing, apart));
    }
    let words = typed.split('-').zip(name.split('-'));
    let leading = words.take_while(|(typed, word)| typed == word).count();
    if leading > 0 {
        return Some((1, typed.split('-').count() - leading, apart));
    }
    let telling = typed.len().min(name.len()) >= TELLING;
    let within = telling && (typed.contains(name) || name.contains(typed));
    within.then_some((2, 0, apart))
}

/// The letters of the longer name between what both start with and what both
/// end with: one for a letter changed, added or left out, two for two swapped.
fn differing(a: &str, b: &str) -> usize {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let same = |(a, b): &(&u8, &u8)| a == b;
    let start = a.iter().zip(b).take_while(same).count();
    let (left_a, left_b) = (&a[start..], &b[start..]);
    let ends = left_a.iter().rev().zip(left_b.iter().rev());
    left_a.len().max(left_b.len()) - ends.take_while(same).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn near(typed: &str, names: &[&str]) -> Vec<String> {
        let names = names.iter().map(|name| (*name).to_owned()).collect();
        nearest(typed, names, 5)
    }

    #[test]
    fn a_letter_changed_added_left_out_or_swapped_is_a_typo() {
        for (typed, name, letters) in [
            ("payments", "paymants", 1),
            ("payments", "payment", 1),
            ("payments", "paymentss", 1),
            ("payments", "paymenst", 2),
            ("web-0", "web-1", 1),
            ("same", "same", 0),
            ("aaaa", "aa", 2),
            ("", "ab", 2),
        ] {
            assert_eq!(differing(typed, name), letters, "{typed} {name}");
            assert_eq!(differing(name, typed), letters, "{name} {typed}");
        }
    }

    /// The pod of the old ReplicaSet is gone: those of the same one come
    /// first, then those of the same Deployment, then the rest of its family.
    #[test]
    fn a_pod_that_was_replaced_leads_to_those_of_its_own() {
        assert_eq!(
            near(
                "web-7d9f8b6c5-abcde",
                &[
                    "api-5c6d7e8f9-aaaaa",
                    "web-5c6d7e8f9-zzzzz",
                    "web-7d9f8b6c5-fghij",
                    "web-worker-66b5f9c4d8-bbbbb",
                    "web-5c6d7e8f9-ccccc",
                ]
            ),
            [
                "web-7d9f8b6c5-fghij",
                "web-5c6d7e8f9-ccccc",
                "web-5c6d7e8f9-zzzzz",
                "web-worker-66b5f9c4d8-bbbbb",
            ]
        );
    }

    #[test]
    fn a_typo_comes_before_a_family_and_that_before_a_part() {
        assert_eq!(
            near(
                "web-api",
                &["db", "my-web-api-v2", "web-frontend", "web-app", "webapi"]
            ),
            ["web-app", "webapi", "web-frontend", "my-web-api-v2"]
        );
        assert_eq!(near("Web", &["wed", "api"]), ["wed"]);
        assert!(near("db", &["web", "a", "cache-db"]).is_empty());
    }

    #[test]
    fn a_name_that_is_there_has_none_like_it() {
        assert!(near("web-0", &["web-0", "web-1"]).is_empty());
    }

    #[test]
    fn no_more_than_asked_for_are_named() {
        let names: Vec<String> = (10..99).map(|n| format!("web-{n}")).collect();
        assert_eq!(nearest("web-x", names, 2), ["web-10", "web-11"]);
    }
}
