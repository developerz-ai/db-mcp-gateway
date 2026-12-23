//! What a credential is called: one list for every place a name can stand, so
//! that none of them knows a name the others do not.

/// Secret inside any longer name: `db_password`, `X-Api-Key`, `tokenValue`. An
/// underscore stands for whatever parts the words, or nothing.
pub(super) const NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "dsn",
    "credential",
    "authorization",
    "cookie",
    "api_key",
    "private_key",
    "signing_key",
    "encryption_key",
    "account_key",
    "access_key",
    "shared_key",
];

/// Not credentials by their name, but these say where the gateway keeps its
/// state.
pub(super) const DB_URLS: &[&str] = &["state_db_url", "target_db_url"];

/// Words that end in `pass` and name no credential, up to where they end.
pub(super) const NO_PASS: &str = r"\b(?:by|com|sur|tres)pass(?:[^\w\\]|_|\z)";

/// One of the names in a text with all that is written on to it, or `pass` with
/// what is set off from it: `USER_PASS`, `passHash` and `pass1`, not `passed`.
/// `word` is what a name goes on with, beside `.` and `-`.
pub(super) fn pattern(word: &str) -> String {
    let names = any_spelling_of(NAMES);
    let rest = format!("[{word}.-]*");
    format!(r"(?:(?:{names}){rest}|pass(?:[_.\d-]{rest})?|(?-i:[pP]ass[A-Z]{rest}))")
}

pub(super) fn db_url_pattern() -> String {
    format!("(?:{})", any_spelling_of(DB_URLS))
}

fn any_spelling_of(names: &[&str]) -> String {
    names.join("|").replace('_', "[ ._-]*")
}

/// Whether a field's name holds one of the names, however it is spelled.
pub(super) fn are_in(field: &str) -> bool {
    let bare: String = field
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    NAMES
        .iter()
        .chain(DB_URLS)
        .any(|name| bare.contains(&name.replace('_', "")))
}
