use proptest::prelude::*;

use super::*;

/// The tokens as one line: names as they resolve, `'` a literal.
fn read(sql: &str) -> String {
    let shown = |token: &Token| match &token.kind {
        Kind::Name(name) if name.quoted => format!("[{}]", name.text),
        Kind::Name(name) => name.text.clone(),
        Kind::Literal => "'".to_owned(),
        Kind::Escaped => "U&".to_owned(),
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
        ("$1 = 1.5e3 $ é_É", "$1 = ' $ é_É"),
        ("a::uuid", "a : : uuid"),
        (
            r#"U&"ord\0065rs" . u&'d\0061t' U&"a""b" u & "c" u"#,
            "U& . ' U& u & [c] u",
        ),
        ("'open from x", "'"),
        (r#""open from x"#, "[open from x]"),
        ("/* open", ""),
        ("$t$ open", "'"),
    ] {
        assert_eq!(read(sql), want, "{sql}");
    }
}

/// Between characters, as the server cuts it.
#[test]
fn a_name_is_as_long_as_postgres_reads_it() {
    let long = format!("{}é", "a".repeat(NAME_BYTES - 1));
    let read = "a".repeat(NAME_BYTES - 1);
    for sql in [format!("{long}.x"), format!(r#""{long}".x"#)] {
        let tokens = tokens(&sql);
        assert_eq!(text(&tokens[0]), Some(read.as_str()), "{sql}");
        assert!(tokens[1].is_symbol('.') && tokens[2].is("x"), "{sql}");
    }
    let whole = "a".repeat(NAME_BYTES);
    assert_eq!(text(&tokens(&whole)[0]), Some(whole.as_str()));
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
    /// Whatever is refused is scanned to its end: every token starts on a
    /// character, after the one before it.
    #[test]
    fn any_text_is_scanned(sql in "[a-zé0-9'\"$*/\\\\.,() \n-]{0,60}") {
        let mut after = 0;
        for token in tokens(&sql) {
            prop_assert!(token.at >= after && sql.is_char_boundary(token.at));
            after = token.at + 1;
        }
    }
}
