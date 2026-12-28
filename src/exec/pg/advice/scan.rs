//! A refused statement cut into the tokens a name can be told by. A scanner,
//! not a parser: the statement did not get past the server's, and all that is
//! asked here is which words are names and which stand in strings or comments.
//! It never fails — an unterminated string or comment ends the statement.

/// Bytes of a name Postgres reads (`NAMEDATALEN - 1`): a longer one is the
/// name it starts with, to the server and so to the advice.
const NAME_BYTES: usize = 63;

/// One token and where in the statement it starts, in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct Token {
    pub(in super::super) kind: Kind,
    pub(in super::super) at: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) enum Kind {
    /// An identifier or a keyword.
    Name(Name),
    /// A string or a number: nothing of it is kept.
    Literal,
    /// A name in Unicode escapes (`U&"…"`): what it spells is not known here.
    Escaped,
    /// `$1`, by its number; one past any there can be is 0, as none is.
    Param(usize),
    /// Any other character, one at a time.
    Symbol(char),
}

/// A name as Postgres resolves it: a bare one in lower case, a quoted one as
/// written, `""` undone; cut at [`NAME_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct Name {
    pub(in super::super) text: String,
    pub(in super::super) quoted: bool,
}

impl Name {
    /// As the statement spells it. It stands for a name there, so it does in
    /// an answer: no list of reserved words is needed to know.
    pub(in super::super) fn spelled(&self) -> String {
        if self.quoted {
            format!("\"{}\"", self.text.replace('"', "\"\""))
        } else {
            self.text.clone()
        }
    }
}

impl Token {
    /// The name, quoted or not.
    pub(in super::super) fn name(&self) -> Option<&Name> {
        match &self.kind {
            Kind::Name(name) => Some(name),
            _ => None,
        }
    }

    /// Whether this is the bare word `keyword`, given in lower case.
    pub(in super::super) fn is(&self, keyword: &str) -> bool {
        matches!(&self.kind, Kind::Name(name) if !name.quoted && name.text == keyword)
    }

    pub(in super::super) fn is_symbol(&self, symbol: char) -> bool {
        self.kind == Kind::Symbol(symbol)
    }
}

pub(in super::super) fn tokens(sql: &str) -> Vec<Token> {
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
        return (None, rest.find(['\n', '\r']).unwrap_or(rest.len()));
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

/// A bare word, or the string or name it is the prefix of (`E'…'`, `B'…'`,
/// `U&"…"`).
fn word(rest: &str) -> (Option<Kind>, usize) {
    let len = prefix_len(rest, |c| c.is_alphanumeric() || matches!(c, '_' | '$'));
    // Postgres folds ASCII letters only.
    let text = cut(&rest[..len]).to_ascii_lowercase();
    let after = &rest[len..];
    if after.starts_with('\'') && matches!(text.as_str(), "e" | "b" | "x" | "n") {
        return (Some(Kind::Literal), len + string_len(after, text == "e"));
    }
    let escaped = match after.get(..2).filter(|_| text == "u") {
        Some("&\"") => Some(Kind::Escaped),
        Some("&'") => Some(Kind::Literal),
        _ => None,
    };
    if escaped.is_some() {
        return (escaped, len + 1 + string_len(&after[1..], false));
    }
    let name = Name {
        text,
        quoted: false,
    };
    (Some(Kind::Name(name)), len)
}

fn quoted_name(rest: &str) -> (Option<Kind>, usize) {
    let len = string_len(rest, false);
    let inner = rest[1..len].strip_suffix('"').unwrap_or(&rest[1..len]);
    let name = Name {
        text: cut(&inner.replace("\"\"", "\"")).to_owned(),
        quoted: true,
    };
    (Some(Kind::Name(name)), len)
}

fn cut(name: &str) -> &str {
    &name[..name.floor_char_boundary(NAME_BYTES)]
}

/// `$1`, `$tag$ … $tag$`, or a lone `$`.
fn dollar(rest: &str) -> (Option<Kind>, usize) {
    let digits = prefix_len(&rest[1..], |c| c.is_ascii_digit());
    if digits > 0 {
        let number = rest[1..=digits].parse().unwrap_or(0);
        return (Some(Kind::Param(number)), 1 + digits);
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
#[path = "scan_tests.rs"]
mod tests;
