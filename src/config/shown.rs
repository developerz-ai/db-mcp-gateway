//! What an error or a warning may repeat of something the operator typed.
//!
//! A mistyped name is what an operator has to see. A credential pasted into
//! the key of a name must not reach the boot log or a CI log, so whatever looks
//! like one is held back, and the message places it by its index and its
//! `file:line:column` instead.

use std::fmt;
use std::path::Path;

use crate::scrub;

/// What every service token starts with (`auth::service_token`).
const TOKEN_PREFIX: &str = "dbmcp_svc_";

/// Nothing but this many hex digits, 128 bits, is no name. A UUID, which some
/// identity providers use for a group, has dashes.
const HEX_RUN: usize = 32;

/// Worded for the masker, which the boot log passes: a colon right behind
/// "credential" would hide the rest of the message.
const HELD_BACK: &str = "(not shown: a credential by its look)";

/// A service token somewhere in `text`, or `text` is one long run of hex
/// digits, or the masker finds something in it, such as a URL with a password.
pub(crate) fn looks_like_credential(text: &str) -> bool {
    let bare = text.trim();
    text.contains(TOKEN_PREFIX)
        || (bare.len() >= HEX_RUN && bare.bytes().all(|b| b.is_ascii_hexdigit()))
        || scrub::shared().map_or(true, |scrubber| scrubber.scrub_str(text) != text)
}

/// `text`, unless it looks like a credential.
pub fn shown(text: &str) -> &str {
    if looks_like_credential(text) {
        HELD_BACK
    } else {
        text
    }
}

/// [`shown`] for a path.
pub fn shown_path(path: &Path) -> String {
    shown(&path.to_string_lossy()).to_owned()
}

/// [`shown`], a name in backquotes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Name<'a>(pub &'a str);

impl fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if looks_like_credential(self.0) {
            f.write_str(HELD_BACK)
        } else {
            write!(f, "`{}`", self.0)
        }
    }
}

/// [`Name`] of a path: `token_file:` and `${FILE:…}` are keys a token is
/// pasted into.
pub(crate) fn path_name(path: &Path) -> String {
    Name(&path.to_string_lossy()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_shown_and_a_credential_is_not() {
        let hex = "0123456789abcdef".repeat(4);
        for name in [
            "engineers",
            "okta|00u1oncall",
            "alice@example.com",
            // An Entra group.
            "6f1d2c3b-4a59-4e6f-8a7b-9c0d1e2f3a4b",
            "review-0123456789abcdef0123456789abcdef",
            "APP_RO_PASSWORD",
            "/run/secrets/app/password",
            "",
        ] {
            assert_eq!(shown(name), name);
            assert_eq!(Name(name).to_string(), format!("`{name}`"));
        }
        for (index, secret) in [
            format!("dbmcp_svc_{hex}"),
            format!(" Bearer dbmcp_svc_{hex}"),
            "dbmcp_svc_cut-short".to_string(),
            hex.clone(),
            format!(" {} ", hex.to_uppercase()),
            hex[..HEX_RUN].to_string(),
            "postgres://app:hunter2@db/app".to_string(),
            "host=db password=hunter2".to_string(),
        ]
        .into_iter()
        .enumerate()
        {
            for (path, text) in [
                ("shown", shown(&secret).to_string()),
                ("Name", Name(&secret).to_string()),
            ] {
                // assert_eq! would print both the fixture and the rendered
                // value into a CI log if masking regressed. Name the case only.
                assert!(text == HELD_BACK, "case {index}, path {path}");
            }
        }
        assert_eq!(shown(&hex[..HEX_RUN - 1]), &hex[..HEX_RUN - 1]);
        // The boot log keeps what follows a name held back.
        let message = format!("kubernetes server {HELD_BACK}: `host` is wrong");
        assert_eq!(shown(&message), message);
    }

    /// The prefix is private to `auth`: a token of this shape is one it takes.
    #[test]
    fn the_prefix_is_the_one_auth_accepts() {
        let token = format!("{TOKEN_PREFIX}{}", "0123456789abcdef".repeat(4));
        let account = crate::config::ServiceAccount {
            name: "bot".into(),
            group: "g".into(),
            tokens: vec![crate::config::Password::Literal(token.into())],
            max_concurrent_requests: None,
            require_upstream: false,
        };
        crate::auth::ServiceTokenStore::from_config(&[account]).expect("a well-formed token");
    }
}
