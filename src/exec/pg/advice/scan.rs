//! A refused statement cut into the tokens a name can be told by. A scanner,
//! not a parser: the statement did not get past the server's, and all that is
//! asked here is which words are names and which stand in strings or comments.
//! It never fails — an unterminated string or comment ends the statement.

/// Bytes of a name Postgres reads (`NAMEDATALEN - 1`): a longer one is the
/// name it starts with, to the server and so to the advice.
const NAME_BYTES: usize = 63;

/// One token and where in the statement it starts, in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Token {
    pub(super) kind: Kind,
    pub(super) at: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    /// An identifier or keyword as Postgres resolves it: a bare one in lower
    /// case, a quoted one as written, `""` undone; cut at [`NAME_BYTES`].
    Name { text: String, quoted: bool },
    /// A string or a number: nothing of it is kept.
    Literal,
    /// `$1`.
    Param,
    /// Any other character, one at a time.
    Symbol(char),
}

impl Token {
    /// The name, quoted or not.
    pub(super) fn name(&self) -> Option<&str> {
        match &self.kind {
            Kind::Name { text, .. } => Some(text),
            _ => None,
        }
    }

    /// Whether this is the bare word `keyword`, given in lower case.
    pub(super) fn is(&self, keyword: &str) -> bool {
        matches!(&self.kind, Kind::Name { text, quoted: false } if text == keyword)
    }

    pub(super) fn is_symbol(&self, symbol: char) -> bool {
        self.kind == Kind::Symbol(symbol)
    }
}

pub(super) fn tokens(sql: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut at = 0;
    while let Some(first) = sql[at..].chars().next() {
        let rest = &sql[at..];
        let (kind, len) = token(rest, first);
        if let Some(kind) = kind {
            tokens.push(Token { kind, at });
        }
        at += len;
    }
    tokens
}

/// The token `rest`, which starts with `first`, starts with — `None` for
/// blanks and comments — and its length in bytes, at least one character's.
fn token(rest: &str, first: char) -> (Option<Kind>, usize) {
    if first.is_whitespace() {
        return (None, first.len_utf8());
    }
    if rest.starts_with("--") {
        return (None, rest.find('\n').unwrap_or(rest.len()));
    }
    if rest.starts_with("/*") {
        return (None, comment_len(rest));
    }
    match first {
        '\'' => (Some(Kind::Literal), string_len(rest, false)),
        '"' => quoted_name(rest),
        '$' => dollar(rest),
        _ if first.is_ascii_digit() => {
            let number = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_');
            (Some(Kind::Literal), prefix_len(rest, number))
        }
        _ if first.is_alphabetic() || first == '_' => word(rest),
        _ => (Some(Kind::Symbol(first)), first.len_utf8()),
    }
}

/// A bare word, or the string it is the prefix of (`E'…'`, `B'…'`).
fn word(rest: &str) -> (Option<Kind>, usize) {
    let len = prefix_len(rest, |c| c.is_alphanumeric() || matches!(c, '_' | '$'));
    // Postgres folds ASCII letters only.
    let text = cut(&rest[..len]).to_ascii_lowercase();
    if rest[len..].starts_with('\'') && matches!(text.as_str(), "e" | "b" | "x" | "n") {
        let string = string_len(&rest[len..], text == "e");
        return (Some(Kind::Literal), len + string);
    }
    let name = Kind::Name {
        text,
        quoted: false,
    };
    (Some(name), len)
}

fn quoted_name(rest: &str) -> (Option<Kind>, usize) {
    let len = string_len(rest, false);
    let inner = rest[1..len].strip_suffix('"').unwrap_or(&rest[1..len]);
    let name = Kind::Name {
        text: cut(&inner.replace("\"\"", "\"")).to_owned(),
        quoted: true,
    };
    (Some(name), len)
}

fn cut(name: &str) -> &str {
    &name[..name.floor_char_boundary(NAME_BYTES)]
}

/// `$1`, `$tag$ … $tag$`, or a lone `$`.
fn dollar(rest: &str) -> (Option<Kind>, usize) {
    let digits = prefix_len(&rest[1..], |c| c.is_ascii_digit());
    if digits > 0 {
        return (Some(Kind::Param), 1 + digits);
    }
    let tag = 1 + prefix_len(&rest[1..], |c| c.is_alphanumeric() || c == '_');
    if !rest[tag..].starts_with('$') {
        return (Some(Kind::Symbol('$')), 1);
    }
    let (open, body) = rest.split_at(tag + 1);
    let end = body.find(open).map_or(rest.len(), |at| 2 * open.len() + at);
    (Some(Kind::Literal), end)
}

/// Length of the string `rest` starts with, both of its quotes included: the
/// quote is its first character, and doubled it stands for itself.
fn string_len(rest: &str, backslash_escapes: bool) -> usize {
    let mut chars = rest.char_indices().peekable();
    let Some((_, quote)) = chars.next() else {
        return 0;
    };
    while let Some((at, c)) = chars.next() {
        if backslash_escapes && c == '\\' {
            chars.next();
        } else if c == quote && chars.next_if(|(_, next)| *next == quote).is_none() {
            return at + c.len_utf8();
        }
    }
    rest.len()
}

/// Length of the comment `rest` starts with; Postgres nests them.
fn comment_len(rest: &str) -> usize {
    let (mut depth, mut at) = (0usize, 0);
    while at < rest.len() {
        let left = &rest.as_bytes()[at..];
        if left.starts_with(b"/*") {
            depth += 1;
            at += 2;
        } else if left.starts_with(b"*/") {
            depth = depth.saturating_sub(1);
            at += 2;
            if depth == 0 {
                return at;
            }
        } else {
            at += 1;
        }
    }
    rest.len()
}

fn prefix_len(text: &str, of: impl Fn(char) -> bool) -> usize {
    text.find(|c| !of(c)).unwrap_or(text.len())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// The tokens as one line: names as they resolve, `'` a literal.
    fn read(sql: &str) -> String {
        let shown = |token: &Token| match &token.kind {
            Kind::Name { text, quoted: true } => format!("[{text}]"),
            Kind::Name { text, .. } => text.clone(),
            Kind::Literal => "'".to_owned(),
            Kind::Param => "$n".to_owned(),
            Kind::Symbol(symbol) => symbol.to_string(),
        };
        tokens(sql).iter().map(shown).collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn names_are_told_from_strings_comments_and_numbers() {
        for (sql, want) in [
            (
                r#"SELECT o."My ""T""" FROM Orders o"#,
                r#"select o . [My "T"] from orders o"#,
            ),
            ("a -- from x\n b /* from /* y */ z */ c", "a b c"),
            (
                "'it''s from' e'\\' from' $$ from x $$ $t$ $$ $t$ x",
                "' ' ' ' x",
            ),
            ("$1 = 1.5e3 $ é_É", "$n = ' $ é_É"),
            ("a::uuid", "a : : uuid"),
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
            assert_eq!(tokens[0].name(), Some(read.as_str()), "{sql}");
            assert!(tokens[1].is_symbol('.') && tokens[2].is("x"), "{sql}");
        }
        let whole = "a".repeat(NAME_BYTES);
        assert_eq!(tokens(&whole)[0].name(), Some(whole.as_str()));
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
}
