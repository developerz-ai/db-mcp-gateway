//! Text that has the shape of a credential and is none. An operator needs to
//! read it: who called, which image runs, which page the IdP was asked for.

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use regex::Captures;

/// Whether to leave a match alone, given the text it was found in.
pub(super) type Benign = fn(&str, &Captures<'_>) -> bool;

pub(super) fn never(_: &str, _: &Captures<'_>) -> bool {
    false
}

/// "basic authentication" next to `Basic <base64>`: only what decodes to
/// `user:password` is a credential, in either base64 alphabet, padded or not,
/// and also when a log line cut it short.
pub(super) fn basic_word(_: &str, found: &Captures<'_>) -> bool {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::Indifferent),
    );
    let mut standard = found[2]
        .trim_end_matches('=')
        .replace('-', "+")
        .replace('_', "/");
    // One leftover digit encodes no byte: the rest still decodes without it.
    if standard.len() % 4 == 1 {
        standard.pop();
    }
    !LENIENT
        .decode(standard)
        .is_ok_and(|credential| credential.contains(&b':'))
}

/// `https://idp:8443/login?hint=alice@example.com`: what looks like userinfo
/// is a port, a path and a query whose last value is a name. Web URLs only; a
/// database's password may start with digits. So may a web one (`1#…`), which
/// is why the query has to look like one.
pub(super) fn port_and_query(_: &str, found: &Captures<'_>) -> bool {
    let Some((before, query)) = found[2].split_once(['?', '#']) else {
        return false;
    };
    let port = before
        .split_once(':')
        .map(|(_, rest)| rest.split_once('/').map_or(rest, |(port, _)| port));
    found[1]
        .get(..4)
        .is_some_and(|s| s.eq_ignore_ascii_case("http"))
        // JSON may escape the slash behind it.
        && port.is_some_and(|port| is_port(port.trim_end_matches('\\')))
        && !before.contains('@')
        && !query.contains([':', '@'])
        && query
            .rsplit(['&', ';', '?', '#'])
            .next()
            .and_then(|last| last.split_once('='))
            .is_some_and(|(key, value)| is_name(key) && is_name(value))
}

fn is_port(text: &str) -> bool {
    (1..=5).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit())
}

/// `sub:alice@example.com`, `app:2.9.1@sha256:…`, or the inside of a web URL
/// that [`port_and_query`] let through. `app:secret@example.com` reads just
/// like the first, and nothing after this pass would catch it, so a name has
/// to say that it is one.
pub(super) fn name_at_domain(text: &str, found: &Captures<'_>) -> bool {
    let start = found.get(0).map_or(0, |whole| whole.start());
    let (before, name, host) = (&text[..start], &found[2], &found[3]);
    follows_a_web_scheme(before)
        || (is_digest(host) && name.chars().all(|c| is_name_char(c) || "/:".contains(c)))
        || (is_mail_domain(host) && is_someone(before, &found[1], name))
}

/// Right behind `http://` or `https://`, as JSON may escape it. Any other URL
/// this pass meets is one the URL passes did not read, not one they spared.
fn follows_a_web_scheme(before: &str) -> bool {
    let scheme = before.trim_end_matches(['/', '\\']);
    before[scheme.len()..].matches('/').count() == 2
        && ["http:", "https:"].iter().any(|web| {
            let start = scheme.len().checked_sub(web.len());
            start
                .and_then(|start| scheme.get(start..))
                .is_some_and(|end| end.eq_ignore_ascii_case(web))
        })
}

fn is_digest(host: &str) -> bool {
    ["sha256:", "sha384:", "sha512:"]
        .iter()
        .any(|algorithm| host.starts_with(algorithm))
}

fn is_name_char(c: char) -> bool {
    c.is_alphanumeric() || "_.+%-".contains(c)
}

/// What separates the fields of a compact log line or JSON.
const SEPARATORS: &[char] = &[
    ',', ';', '|', '&', '"', '\'', '(', ')', '[', ']', '{', '}', '<', '>',
];

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.chars().all(is_name_char)
}

/// Last labels of the addresses databases live at, where nobody has mail.
const PRIVATE_DOMAINS: &[&str] = &["internal", "local", "lan", "svc"];

/// A public host with no port or path, and whatever follows it in the same
/// field list. Neither `db` nor `10.0.0.5` receives mail.
fn is_mail_domain(host: &str) -> bool {
    let end = host.find([',', ';', '|', '&', '"', '\'', ')', ']', '}', '>', '\\']);
    let domain = host[..end.unwrap_or(host.len())].trim_end_matches(['.', ':', '!', '?']);
    let is_public = |(name, top): (&str, &str)| {
        !name.is_empty()
            && top.chars().all(char::is_alphabetic)
            && !PRIVATE_DOMAINS
                .iter()
                .any(|it| it.eq_ignore_ascii_case(top))
    };
    domain
        .chars()
        .all(|c| c.is_alphanumeric() || "_.-".contains(c))
        && domain.rsplit_once('.').is_some_and(is_public)
}

/// The last word of a label whose value is a person or an account.
const IDENTITY: &[&str] = &[
    "sub",
    "subject",
    "user",
    "username",
    "email",
    "mail",
    "mailto",
    "login",
    "actor",
    "principal",
    "upn",
    "identity",
    "acct",
];

/// `user:alice`, or a field list that ends in it: `level:info,user:alice`.
/// The label must open its field: in `//app@user:secret` and `user=app:secret`
/// it is part of a credential.
fn is_someone(before: &str, label: &str, name: &str) -> bool {
    let is_labelled = |field: &str| {
        field.split_once([':', '=']).is_some_and(|(key, value)| {
            let word = key.rsplit(['_', '.', '-']).next().unwrap_or_default();
            is_name(value) && IDENTITY.iter().any(|it| it.eq_ignore_ascii_case(word))
        })
    };
    // Another address in the list has to be someone's as well.
    let is_field = |field: &str| match field.split_once('@') {
        Some((someone, host)) => is_labelled(someone) && is_mail_domain(host),
        None => field.chars().all(|c| is_name_char(c) || ":=".contains(c)),
    };
    let list = format!("{label}{name}");
    let mut fields = list.rsplit(SEPARATORS);
    !before.ends_with(['@', '=', ':', '/', '\\', '.', '-'])
        && fields.next().is_some_and(is_labelled)
        && fields.all(is_field)
}

/// `AUTH is not sent`, `--password is required`, `--password <PASSWORD>`: a
/// word of the sentence or a placeholder where the credential would stand.
pub(super) fn prose(_: &str, found: &Captures<'_>) -> bool {
    const WORDS: &[&str] = &[
        "and", "are", "as", "before", "but", "by", "can", "cannot", "command", "error", "expects",
        "failed", "failure", "flag", "for", "from", "if", "in", "is", "must", "needs", "not", "on",
        "option", "or", "refused", "required", "requires", "takes", "the", "to", "was", "with",
        "without",
    ];
    let word = found[2].trim_end_matches(['.', ',', ';', ':', ')', ']', '`', '"', '\'']);
    let placeholder = word.strip_prefix('<').and_then(|w| w.strip_suffix('>'));
    WORDS.contains(&word) || placeholder.is_some_and(is_name)
}
