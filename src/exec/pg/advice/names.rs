//! Names as an answer gives them: spelled as SQL would, few, each once.

const MAX_NEAR_MISSES: usize = 5;
/// Names listed when they are all the answer there is.
pub(super) const MAX_LISTED: usize = 40;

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

pub(super) fn list<'a>(names: impl ExactSizeIterator<Item = &'a str>) -> String {
    let more = names.len().saturating_sub(MAX_LISTED);
    let mut listed = names.take(MAX_LISTED).collect::<Vec<_>>().join(", ");
    if more > 0 {
        listed.push_str(&format!(" and {more} more"));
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

/// `name` as SQL would name it: quoted unless it reads the same bare.
pub(super) fn spell(name: &str) -> String {
    let bare = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '$');
    let starts_bare = name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_');
    if starts_bare && name.chars().all(bare) {
        name.to_owned()
    } else {
        format!("\"{}\"", name.replace('"', "\"\""))
    }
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
    fn a_name_is_quoted_when_it_would_not_read_the_same_bare() {
        for (name, spelled) in [
            ("a_1$", "a_1$"),
            ("Name", r#""Name""#),
            ("1a", r#""1a""#),
            (r#"a"b"#, r#""a""b""#),
            ("", r#""""#),
        ] {
            assert_eq!(spell(name), spelled);
        }
        assert!(folded("userid", r#"o."userId""#) && !folded("user_id", r#""userId""#));
        assert!(!folded("userid", "userid"));
    }

    #[test]
    fn a_long_list_says_how_much_is_left_out() {
        let names: Vec<String> = (0..MAX_LISTED + 2).map(|at| at.to_string()).collect();
        let listed = list(names.iter().map(String::as_str));
        assert!(listed.starts_with("0, 1, ") && listed.ends_with(" 39 and 2 more"));
    }
}
