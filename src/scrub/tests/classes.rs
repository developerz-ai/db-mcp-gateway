//! What has to hold for every member of a class, tried on all of them.

use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::secret;
use crate::scrub::folded::LETTER;
use crate::scrub::names::{DB_URLS, NAMES};
use crate::scrub::{REDACTED, patterns, shared};

/// `name`, whose words an underscore parts, in the ways it is written.
fn spellings(name: &str) -> Vec<String> {
    let mut camel = String::new();
    for word in name.split('_') {
        let (first, rest) = word.split_at(1);
        camel.push_str(&first.to_uppercase());
        camel.push_str(rest);
    }
    let lower_camel = format!("{}{}", &name[..1], &camel[1..]);
    vec![
        name.to_owned(),
        name.to_uppercase(),
        name.replace('_', "-"),
        name.replace('_', ""),
        camel,
        lower_camel,
    ]
}

#[test]
fn every_name_works_in_every_form() {
    let scrubber = shared().expect("patterns compile");
    let s = secret();
    let mut leaks = Vec::new();
    for name in NAMES.iter().chain(DB_URLS).chain(&["pass"]) {
        for key in spellings(name) {
            let mut field = json!({ "outer": { &key: { "inner": [&s, 1] } }, "kept": "kept" });
            scrubber.scrub_json(&mut field);
            assert_eq!(field["kept"], "kept", "{key}");
            let compact = json!({ &key: format!("a {s}") }).to_string();
            let nested = Value::String(compact.clone()).to_string();
            let mut texts = vec![
                format!("{key}={s}"),
                format!("{key} = 'a {s}'"),
                format!("x {key}: {s}"),
                format!("a:\n  {key}:\n  - a\n\n  - {s}\n"),
                format!("{key}%3D{s}"),
                format!("x[{key}]={s}"),
                format!("T {{ {key}: Some(\"a {s}\") }}"),
                format!("sent {compact}"),
                format!("sent {nested}"),
            ];
            // The state URLs are environment variables and nothing else.
            if !DB_URLS.contains(name) {
                texts.extend([
                    format!("my_{key}={s}"),
                    format!("{key}_v2={s}"),
                    format!("run --{key} {s}"),
                    format!(r#"["--{key}", "a {s}"]"#),
                    format!("<{key}>{s}</{key}>"),
                    format!("{key} '{s}'"),
                    format!(r#"("{key}", "{s}")"#),
                ]);
            }
            let masked = texts.iter().map(|text| scrubber.scrub_str(text));
            let shown = masked.chain([field.to_string()]);
            leaks.extend(shown.filter(|text| text.contains(&s) || !text.contains(REDACTED)));
        }
    }
    assert!(leaks.is_empty(), "leaked:\n{}", leaks.join("\n"));
}

/// Whatever text masks an assignment to a name masks a field of that name.
#[test]
fn a_field_is_judged_like_an_assignment() {
    let scrubber = shared().expect("patterns compile");
    for (key, sensitive) in [
        ("DB_PASS", true),
        ("dbPass", true),
        ("userpass", true),
        ("shared_key", true),
        ("sharedKeyBase64", true),
        ("api key", true),
        ("password[0]", true),
        ("token_file", true),
        ("bypass", false),
        ("passed", false),
        ("PASSED", false),
        ("compass", false),
        ("primary_key", false),
    ] {
        let mut field = json!({ key: "x" });
        scrubber.scrub_json(&mut field);
        assert_eq!(field[key] == REDACTED, sensitive, "{key}");
    }
}

/// Every statement that sets a password, one token a part, `§` for the secret.
const CLAUSES: &[&[&str]] = &[
    &["ALTER ROLE app", "PASSWORD", "'a §'"],
    &["ALTER ROLE app ENCRYPTED", "PASSWORD", "E'a'", "'b §'"],
    &["ALTER ROLE app", "PASSWORD", "$$a §$$"],
    &["CREATE LOGIN app WITH", "PASSWORD", "=", "N'a §'"],
    &["SET", "PASSWORD", "=", "PASSWORD", "(", "'a §'", ")"],
    &["SET", "PASSWORD", "FOR", "app", "=", "'a §'"],
    &["SET", "PASSWORD", "FOR", "'u=v'", "@", "'%'", "=", "'a §'"],
    &["SET", "PASSWORD", "FOR", "u", "@", "h", "=", "'a §'"],
    &["IDENTIFIED", "BY", "'a §'"],
    &["IDENTIFIED", "BY", "PASSWORD", "'a §'"],
    &["IDENTIFIED", "BY", "'x'", "REPLACE", "'a §'"],
    &["IDENTIFIED", "WITH", "p", "AS", "'a §'"],
    &["IDENTIFIED", "WITH", "'p'", "BY", "\"a §\""],
    &["IDENTIFIED", "VIA", "p", "OR", "q", "USING", "'a §'"],
];

const GAPS: &[&str] = &[
    " ",
    "\r\n  ",
    " -- note\n",
    "--it's \"one\"\n ",
    " # it's; one\n",
    " /* note */ ",
    "/**/",
    " /* it's; \"one\" */ ",
    " /* by 'x' */ ",
    " /* a /* b */ 'c' */ ",
    " /* a -- 'b' */ -- 'c'\n/* 'd' */ ",
];

#[test]
fn a_comment_may_stand_between_any_two_tokens() {
    let scrubber = shared().expect("patterns compile");
    let s = secret();
    let mut leaks = Vec::new();
    for clause in CLAUSES {
        for gap in GAPS {
            // Once behind each token, then behind all of them.
            for place in 0..=clause.len() {
                let mut sql = String::new();
                for (index, token) in clause.iter().enumerate() {
                    sql.push_str(token);
                    let here = place == index || place == clause.len();
                    sql.push_str(if here { gap } else { " " });
                }
                let sql = sql.replace('§', &s);
                let sent = json!({ "sql": sql }).to_string();
                let logged = Value::String(sent.clone()).to_string();
                for text in [sql, sent, logged] {
                    let masked = scrubber.scrub_str(&text);
                    if masked.contains(&s) {
                        leaks.push(format!("{text} -> {masked}"));
                    }
                }
            }
        }
    }
    assert!(leaks.is_empty(), "leaked:\n{}", leaks.join("\n"));
}

/// The text of an error can be a caller's: none may keep a worker busy.
#[test]
fn a_text_written_to_be_slow_is_masked_soon() {
    /// For a debug build on a loaded machine.
    const SOON: Duration = Duration::from_secs(10);
    let scrubber = shared().expect("patterns compile");
    for part in [
        "password",
        "password ",
        "password (",
        "password for token_file ",
        "&lt;password token_file ",
        "password\"\",",
        "token_file=",
        "token_",
        "bypass ",
        "basic auth ",
        "db_mcp_gateway::",
        "identified by ",
        "a:",
        "a:b@",
        "a://b:",
        "://",
        "--",
        "eyJhbGci.",
    ] {
        let text = format!("{} {}", part.repeat(64 * 1024 / part.len()), secret());
        let started = Instant::now();
        scrubber.scrub_str(&text);
        assert!(started.elapsed() < SOON, "{part}: {:?}", started.elapsed());
    }
}

/// `regex` leaves its fast engines aside, without a word, when they are not
/// compiled in or the expression has become too large for them. This takes 1 ms
/// with them and 700 without; the best of five, as the machine may be busy.
#[test]
fn a_long_text_goes_through_the_fast_engines() {
    let scrubber = shared().expect("patterns compile");
    let text = "password ".repeat(7 * 1024);
    let once = || {
        let started = Instant::now();
        scrubber.scrub_str(&text);
        started.elapsed()
    };
    let best = (0..5).map(|_| once()).min().expect("five");
    assert!(best < Duration::from_millis(100), "{best:?}");
}

/// What stands for a letter past ASCII must not be part of what is looked for.
#[test]
fn the_letter_of_a_folded_text_is_in_no_pattern() {
    let marker = patterns::marker().to_lowercase();
    assert!(!marker.contains(LETTER), "{marker}");
}

/// Letters of any script are part of a name, and a space of any kind ends it.
#[test]
fn names_and_spaces_past_ascii() {
    let scrubber = shared().expect("patterns compile");
    let s = secret();
    for text in [
        format!("password_año={s}"),
        format!("contraseña_password: {s}"),
        format!("token名 = '{s}'"),
        format!("run --password\u{a0}{s} -h db"),
        format!("run --token\u{3000}{s} -h db"),
        format!("PASSWORD\u{2003}'{s}'"),
        format!("password[٣]={s}"),
        format!("pass٣={s}"),
        format!("PASSWORD--«{s}»=x"),
        format!("to\u{212a}en={s}"),
        format!("passHas\u{212a}={s}"),
        format!("passHaſh={s}"),
        format!("password_file\"&#٦1;{s}"),
    ] {
        let masked = scrubber.scrub_str(&text);
        assert!(!masked.contains(&s), "{text} -> {masked}");
    }
    for text in [
        "le mot de passe a expiré : réessayez",
        "Пароль: token просрочен",
        "“bypass”: 是",
        "é token_file: /run/token",
        "token_保存_file: /run/token",
        "db_mcp_gateway::token名::worker failed",
        // Not `passHash`: that name is told by its case, and this `s` has none.
        "pasſHash=1",
    ] {
        assert_eq!(scrubber.scrub_str(text), text);
    }
}
