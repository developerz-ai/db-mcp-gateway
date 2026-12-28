//! Names as an answer gives them: spelled as SQL would, few, each once.

pub(super) const MAX_NEAR_MISSES: usize = 5;
/// Names listed when they are all the answer there is.
pub(in super::super) const MAX_LISTED: usize = 40;

/// The first few of `near` by key, then name, each once.
pub(super) fn nearest<K: Ord>(mut near: Vec<(K, String)>) -> Vec<String> {
    near.sort();
    let mut names: Vec<String> = Vec::new();
    for (_, name) in near {
        if names.len() < MAX_NEAR_MISSES && !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Bytes all the lists of an answer have together.
const ROOM: usize = 1_600;

/// `names`, as many as one of `lists` has room for. It says when there are
/// more: a list that looks complete tells the caller what is not in it is
/// wrong.
pub(in super::super) fn list<'a>(names: impl IntoIterator<Item = &'a str>, lists: usize) -> String {
    let room = ROOM / lists.max(1);
    let mut listed = String::new();
    for (at, name) in names.into_iter().enumerate() {
        if at == MAX_LISTED || listed.len() + name.len() > room {
            listed.push_str(" and more");
            break;
        }
        listed.push_str(if at == 0 { "" } else { ", " });
        listed.push_str(name);
    }
    listed
}

/// Whether `spelled` is `typed` but for the case an unquoted name loses.
pub(super) fn folded(typed: &str, spelled: &str) -> bool {
    let bare = spelled.rsplit('.').next().unwrap_or(spelled);
    bare.starts_with('"') && bare.trim_matches('"').eq_ignore_ascii_case(typed)
}

pub(super) fn needs_quotes(spelled: &str) -> String {
    format!("an unquoted name is read in lower case: write {spelled}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn near_misses_are_few_and_each_told_once() {
        let near = (0..12).map(|at| (at / 2, format!("n{}", at / 2))).collect();
        assert_eq!(nearest(near), ["n0", "n1", "n2", "n3", "n4"]);
    }

    #[test]
    fn a_name_that_lost_its_capitals_is_told_from_another() {
        assert!(folded("userid", r#"o."userId""#) && !folded("user_id", r#""userId""#));
        assert!(!folded("userid", "userid"));
    }

    #[test]
    fn a_long_list_says_that_there_is_more() {
        let names: Vec<String> = (0..=MAX_LISTED).map(|at| at.to_string()).collect();
        let names = |many: usize| names.iter().take(many).map(String::as_str);
        assert!(list(names(MAX_LISTED), 1).ends_with(", 38, 39"));
        assert!(list(names(MAX_LISTED + 1), 1).ends_with(", 38, 39 and more"));
        // Never in a name, whatever stands in it.
        let long = ["'customer, of old'"; MAX_LISTED];
        let listed = list(long, 4);
        assert!(listed.len() <= ROOM / 4 + " and more".len(), "{listed}");
        assert!(
            listed.ends_with(", 'customer, of old' and more"),
            "{listed}"
        );
    }
}
