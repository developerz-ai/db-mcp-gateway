//! Values nobody thought of, behind each way to introduce one.

use base64::Engine as _;
use base64::prelude::BASE64_STANDARD;
use proptest::prelude::*;
use proptest::sample::select;

use super::secret;
use crate::scrub::names::NAMES;
use crate::scrub::shared;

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
