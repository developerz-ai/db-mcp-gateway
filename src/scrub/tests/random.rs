//! Values nobody thought of, behind each way to introduce one.

use std::ops::Range;
use std::sync::LazyLock;

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use proptest::prelude::*;
use proptest::sample::select;
use regex::Regex;

use super::secret;
use crate::scrub::names::{DB_URLS, NAMES};
use crate::scrub::{patterns, shared};

/// `¶` stands for a name, `§` for the value.
const MARKERS: &[&str] = &[
    "¶=§",
    "¶: §",
    "¶ => §",
    "¶ := '§'",
    "¶:\n  - §",
    "¶%3D§",
    r#""¶":"§""#,
    r#"\"¶\": \"§\""#,
    "x[¶]=§",
    "¶ '§'",
    "¶(\"§\")",
    "¶ { raw: §",
    "--¶ §",
    r#"["--¶", "§"]"#,
    r#"("¶", "§")"#,
    "<¶>§</¶>",
    "PASSWORD '§'",
    "PASSWORD /* x */ §",
    "IDENTIFIED WITH 'p' AS '§'",
    "AUTH app §",
    r#""auth","§""#,
    "Bearer §",
    "Cookie: §",
    "Authorization: Digest §",
];

fn name() -> impl Strategy<Value = String> {
    let affixed = (
        select(&["", "db_", "X-", "a.b.", "old"][..]),
        select(NAMES),
        select(&["", "s", "1", "_hash", "-prod", "String"][..]),
    )
        .prop_map(|(before, name, after)| format!("{before}{name}{after}"));
    prop_oneof![
        4 => (affixed, any::<bool>()).prop_map(|(name, upper)| {
            if upper { name.to_uppercase() } else { name }
        }),
        1 => select(&["pass", "PASS", "DB_PASS", "dbpass", "passHash", "pass_1"][..])
            .prop_map(str::to_owned),
    ]
}

/// Mostly what quotes, separates, closes or escapes.
fn value() -> impl Strategy<Value = String> {
    let part = prop_oneof![
        r#"[\\'"`,;:=(){}\[\]<>/@#$ \n\r\t]{1,4}"#,
        "[A-Za-z0-9]{1,6}",
        "[ -~]{1,5}",
        select(&["\\n", "*/", "''", "\"\"", "-- ", "=\"", "\\\"", "}}"][..])
            .prop_map(str::to_owned),
    ];
    prop::collection::vec(part, 2..10).prop_map(|parts| parts.concat())
}

/// The marker as the expression itself finds it, without a folded text.
fn marker_as_written(expression: &Regex, text: &str) -> Option<Range<usize>> {
    let mut at = 0;
    while let Some(found) = expression.captures_at(text, at) {
        let end = found.get(0)?.end();
        if let Some(name) = found.iter().skip(1).flatten().next() {
            return Some(name.end()..end);
        }
        at = end;
    }
    None
}

/// Text in which any character may have become one past ASCII that looks or
/// counts like it.
fn text_past_ascii() -> impl Strategy<Value = String> {
    const PARTS: &[&str] = &[
        "pass",
        "Pass",
        "Hash",
        "auth",
        "AUTH",
        "bypass",
        "identified",
        "with",
        "by",
        "value",
        "bearer ",
        "for",
        "_file",
        "File",
        "db_mcp_gateway::",
        " (read tier): ",
        "tokens[1]: ",
        "env var ",
        "-----BEGIN ",
        "PRIVATE KEY",
        "&#61;",
        "&#58;",
        "&#34;",
        "&#39;",
        "%3D",
        "%22",
        "%5B1%5D",
        r"\u003d",
        r"\x3a",
        "\u{1b}[31m",
        "=",
        ": ",
        "=>",
        "\"",
        "'",
        "(",
        ")",
        "[",
        "]",
        "{",
        "<",
        ">",
        "--",
        "/*",
        "_utf8'",
        "0x1",
        " ",
        "\n",
        r"\n",
        ",",
        ";",
        "-",
        "x",
        "7",
    ];
    let part = prop_oneof![select(PARTS), select(NAMES), select(DB_URLS)];
    let past_ascii = |(character, turn, other): (char, u8, char)| match character {
        _ if turn > 0 => character,
        's' | 'S' => 'ſ',
        'k' | 'K' => '\u{212a}',
        '0'..='9' => '٠',
        ' ' => '\u{a0}',
        _ => other,
    };
    let other = select(
        &[
            'é', '名', '٣', '²', '«', '，', '\u{301}', '\u{200d}', '\u{3000}', '😀',
        ][..],
    );
    prop::collection::vec(part, 1..8)
        .prop_flat_map(move |parts| {
            let characters: Vec<char> = parts.concat().chars().collect();
            let each = prop::collection::vec((0..12_u8, other.clone()), characters.len());
            (Just(characters), each)
        })
        .prop_map(move |(characters, each)| {
            let turned = characters.into_iter().zip(each);
            turned
                .map(|(c, (turn, other))| past_ascii((c, turn, other)))
                .collect()
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2_000))]

    /// Without the table of letters the search finds what it finds with it, at
    /// the same place.
    #[test]
    fn a_folded_text_has_the_marker_of_the_text(text in text_past_ascii()) {
        static AS_WRITTEN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(&patterns::marker()).expect("patterns compile"));
        let scrubber = shared().expect("patterns compile");
        prop_assert_eq!(scrubber.first_marker(&text), marker_as_written(&AS_WRITTEN, &text));
    }
}

proptest! {
    #[test]
    fn no_five_characters_of_a_value_survive(
        before in r#"([ -~]|\n){0,30}"#,
        gap in select(&[" ", "\n", "\t", ";", "(", "\"", "\\n", "\r\n"][..]),
        marker in select(MARKERS),
        name in name(),
        value in value(),
        after in r#"([ -~]|\n){0,30}"#,
    ) {
        let marker = marker.replace('¶', &name);
        // Basic auth has a credential in base64, and nothing else.
        let encoded = BASE64_STANDARD.encode(&value);
        let scrubber = shared().expect("patterns compile");
        for (marker, value) in [(marker.as_str(), &value), ("Basic §", &encoded)] {
            let text = format!("{before}{gap}{}{after}", marker.replace('§', value));
            let masked = scrubber.scrub_str(&text);
            // What the text around it has too shows nothing of the value.
            let around = format!("{before}{gap}{}", marker.replace('§', "\n"));
            let characters: Vec<char> = value.chars().collect();
            for five in characters.windows(5) {
                let five: String = five.iter().collect();
                if !five.trim().is_empty() && !around.contains(&five) {
                    prop_assert!(!masked.contains(&five), "{five:?} of {text:?} -> {masked:?}");
                }
            }
        }
    }

    /// The masker looks for the end of a login: any printable password, with a
    /// space too where something other than a space shows the end.
    #[test]
    fn no_password_survives_in_a_login(
        before in "[ -~]{0,20}",
        noise in r#"[!-~]{0,6}|[\\'"$@/:;,=%#?&|<>(){}\[\]]{0,6}"#,
        tail in r#"[!-~]{0,6}|[\\'"$@/:;,=%#?&|<>(){}\[\]]{0,6}"#,
        after in "[ -~]{0,20}",
    ) {
        let s = secret();
        let password = format!("{noise}{s}{tail}");
        let scrubber = shared().expect("patterns compile");
        for text in [
            format!("postgres://app:{password}@db.internal/app"),
            format!("postgres://app:a {password}@db.internal/app"),
            format!("http://app:{password}@es.example.com:9200/x"),
            format!(r"mongodb:\/\/{password}@db.internal"),
            format!("dial app:{password}@tcp(db.internal:3306)/app"),
            format!("dial app:a {password}@tcp(db.internal:3306)/app"),
            format!("proxy app:{password}@db.internal:6432 refused"),
            format!("dial user:{password}@db.example.com refused"),
        ] {
            let text = format!("{before} {text} {after}");
            let masked = scrubber.scrub_str(&text);
            prop_assert!(!masked.contains(&s), "{} -> {}", text, masked);
        }
    }
}
