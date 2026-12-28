use proptest::prelude::*;

use super::*;

/// The tokens as one line: names as they resolve, `'` a literal, `?` what is
/// not known.
fn read(sql: &str) -> String {
    let shown = |token: &Token| match &token.kind {
        Kind::Name(name) if name.quoted => format!("[{}]", name.text),
        Kind::Name(name) => name.text.clone(),
        Kind::Literal => "'".to_owned(),
        Kind::Unknown => "?".to_owned(),
        Kind::Param(number) => format!("${number}"),
        Kind::Symbol(symbol) => symbol.to_string(),
    };
    tokens(sql).iter().map(shown).collect::<Vec<_>>().join(" ")
}

fn text(token: &Token) -> Option<&str> {
    token.name().map(|name| name.text.as_str())
}

#[test]
fn names_are_told_from_strings_comments_and_numbers() {
    for (sql, want) in [
        (
            r#"SELECT o."My ""T""" FROM Orders o"#,
            r#"select o . [My "T"] from orders o"#,
        ),
        ("a -- from x\n b /* from /* y */ z */ c", "a b c"),
        // Either ends the line, to the server.
        ("a -- from x\r b -- y\r\n c", "a b c"),
        (
            "'it''s from' e'\\' from' $$ from x $$ $t$ $$ $t$ x",
            "' ' ' ' x",
        ),
        ("$1 = 1.5e3 $ é_ß", "$1 = ' $ é_ß"),
        ("1 1_000 .5 1e5 1e-5 0x1F", "' ' . ' ' ' - ' '"),
        // One name, to the server: it reads bytes.
        (
            "Sal🙂Ary a\u{a0}b \u{3000}c x\u{301}٣$1",
            "sal🙂ary a\u{a0}b \u{3000}c x\u{301}٣$1",
        ),
        ("$🙂$ from x $🙂$ y", "' y"),
        // Up to a database's encoding, or refused by the server.
        ("É_x o.É", "? o . ?"),
        ("1st 0b1 1ex", "? ? ?"),
        ("a::uuid", "a : : uuid"),
        (
            r#"U&"ord\0065rs" . u&'d\0061t' U&"a""b" u & "c" u"#,
            "? . ' ? u & [c] u",
        ),
        ("'open from x", "'"),
        (r#""open from x"#, "?"),
        ("/* open", ""),
        ("$t$ open", "'"),
    ] {
        assert_eq!(read(sql), want, "{sql}");
    }
}

#[test]
fn a_name_is_as_long_as_postgres_reads_it() {
    let whole = "a".repeat(NAME_BYTES);
    // How many bytes the last character is of depends on the encoding.
    let (long, unknown) = (
        format!("{whole}b"),
        format!("{}é", "a".repeat(NAME_BYTES - 1)),
    );
    for (name, read) in [
        (&whole, Some(whole.as_str())),
        (&long, Some(whole.as_str())),
        (&unknown, None),
    ] {
        for sql in [format!("{name}.x"), format!(r#""{name}".x"#)] {
            let tokens = tokens(&sql);
            assert_eq!(text(&tokens[0]), read, "{sql}");
            assert!(tokens[1].is_symbol('.') && tokens[2].is("x"), "{sql}");
        }
    }
}

/// Every one of them has its place in `scan.l`; those of none are refused, or
/// were in an older version.
#[test]
fn a_character_of_no_sql_is_not_known() {
    let unknown = (0..=0x7f_u8).map(char::from).filter(|c| {
        // Behind a blank, for the strings some of them open.
        let read = tokens(&format!("a {c}"));
        read.iter().any(|token| token.kind == Kind::Unknown)
    });
    let expected = (0..=0x7f_u8).map(char::from).filter(|c| {
        // An open quote is no name.
        let of_sql = " \t\n\r\u{b}\u{c}+-*/<>=~!@#%^&|`?,()[].;:$'_";
        !c.is_ascii_alphanumeric() && !of_sql.contains(*c)
    });
    assert!(unknown.eq(expected));
}

/// What `scan.l` takes for one bare name: a letter, `_` or any byte past ASCII,
/// then any of those, digits and `$`.
pub(in super::super::super) fn bare_name() -> impl Strategy<Value = String> {
    "[A-Za-z_\\u{80}-\\u{10ffff}][A-Za-z0-9_$\\u{80}-\\u{10ffff}]{0,30}"
}

/// Read again, it is the same name: a reserved word cannot stand bare in
/// a statement, nor in the answer to it.
#[test]
fn a_name_is_spelled_as_the_statement_does() {
    for (written, spelled) in [
        ("Orders", "orders"),
        (r#""order""#, r#""order""#),
        (r#""My ""T""""#, r#""My ""T""""#),
    ] {
        let read = tokens(written).remove(0);
        let name = read.name().expect("a name");
        assert_eq!(name.spelled(), spelled);
        assert_eq!(text(&tokens(spelled)[0]), Some(name.text.as_str()));
    }
}

#[test]
fn a_token_knows_where_it_starts() {
    let sql = "SELECT 'é', x FROM t";
    let x = tokens(sql).into_iter().find(|token| token.is("x"));
    assert_eq!(x.map(|token| &sql[token.at..=token.at]), Some("x"));
}

proptest! {
    /// It is read as that one name, or not known: never as a part of it.
    #[test]
    fn a_bare_name_is_one_token(name in bare_name()) {
        let read = tokens(&name);
        prop_assert_eq!(read.len(), 1, "{:?}", &read);
        prop_assert_eq!((read[0].at, read[0].end), (0, name.len()));
        let encoded = |c: char| !c.is_ascii() && c.is_uppercase();
        if read[0].kind == Kind::Unknown {
            prop_assert!(name.contains(encoded) || name.len() > NAME_BYTES);
        } else {
            let folded = name.to_ascii_lowercase();
            prop_assert_eq!(text(&read[0]), Some(folded.as_str()));
        }
    }

    /// Whatever is refused is scanned to its end: every token starts on a
    /// character, after the one before it.
    #[test]
    fn any_text_is_scanned(sql in "[a-zé0-9'\"$*/\\\\.,() \n-]{0,60}") {
        let mut after = 0;
        for token in tokens(&sql) {
            prop_assert!(token.at >= after && sql.is_char_boundary(token.at));
            prop_assert!(token.end > token.at && sql.is_char_boundary(token.end));
            after = token.end;
        }
    }
}
