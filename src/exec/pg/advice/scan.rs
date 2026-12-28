//! A refused statement cut into the tokens a name can be told by: for the
//! advice, and for the redaction, which repeats one. A scanner, not a parser:
//! the statement did not get past the server's, and all that is asked here is
//! which words are names and which stand in strings or comments.
//! It never fails: an unterminated string or comment ends the statement, and
//! what it cannot tell how Postgres reads it says so ([`Kind::Unknown`]).

/// Bytes of a name Postgres reads (`NAMEDATALEN - 1`): a longer one is the
/// name it starts with, to the server and so to the advice.
const NAME_BYTES: usize = 63;

/// One token and where in the statement it stands, in bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) struct Token {
    pub(in super::super) kind: Kind,
    pub(in super::super) at: usize,
    pub(in super::super) end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in super::super) enum Kind {
    /// An identifier or a keyword.
    Name(Name),
    /// A string or a number: nothing of it is kept.
    Literal,
    /// What Postgres makes of it is not known here: a name in Unicode escapes
    /// (`U&"…"`), one that the encoding of the database has a say in or that
    /// does not end, a number with letters behind it, a character that stands
    /// in no SQL.
    Unknown,
    /// `$1`, by its number; one past any there can be is 0, as none is.
    Param(usize),
    /// A character of an operator or of the punctuation, one at a time.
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
    scan(sql).collect()
}

/// The tokens of `sql`, which starts at one, read as they are asked for.
pub(in super::super) fn scan(sql: &str) -> impl Iterator<Item = Token> {
    let mut end = 0;
    std::iter::from_fn(move || {
        loop {
            let (at, rest) = (end, &sql[end..]);
            let (kind, len) = token(rest, rest.chars().next()?);
            end += len;
            if let Some(kind) = kind {
                return Some(Token { kind, at, end });
            }
        }
    })
}

/// The token `rest`, which starts with `first`, starts with — `None` for
/// blanks and comments — and its length in bytes, at least one character's.
fn token(rest: &str, first: char) -> (Option<Kind>, usize) {
    if matches!(first, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c') {
        return (None, 1);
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
        _ if first.is_ascii_digit() => number(rest),
        _ if starts_name(first) => word(rest),
        _ if SYMBOLS.contains(first) => (Some(Kind::Symbol(first)), 1),
        _ => (Some(Kind::Unknown), 1),
    }
}

const SYMBOLS: &str = "+-*/<>=~!@#%^&|`?,()[].;:";

/// What a bare name starts with. Every character past ASCII is one of a name
/// to Postgres, which reads bytes: an emoji and a wide blank as well.
fn starts_name(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || !c.is_ascii()
}

fn is_of_name(c: char) -> bool {
    starts_name(c) || c.is_ascii_digit() || c == '$'
}

/// `1`, `1_000`, `1.5e3`, `0x1F`. With other letters behind it, it is refused
/// since version 15, and up to 14 a number and a name.
fn number(rest: &str) -> (Option<Kind>, usize) {
    let len = prefix_len(rest, |c| is_of_name(c) || c == '.');
    let digits = |c: char| c.is_ascii_digit() || matches!(c, '.' | '_');
    let kind = match rest[..len].trim_start_matches(digits).split_at_checked(1) {
        None => Kind::Literal,
        Some(("e" | "E", exponent)) if exponent.chars().all(digits) => Kind::Literal,
        Some(("x" | "X", hex)) if hex.chars().all(|c| c.is_ascii_hexdigit() || c == '_') => {
            Kind::Literal
        }
        _ => Kind::Unknown,
    };
    (Some(kind), len)
}

/// A bare word, or the string or name it is the prefix of (`E'…'`, `B'…'`,
/// `U&"…"`).
fn word(rest: &str) -> (Option<Kind>, usize) {
    let len = prefix_len(rest, is_of_name);
    // Postgres folds ASCII letters, and others where one takes one byte.
    let folds = |c: char| !c.is_ascii() && c.is_uppercase();
    let text = cut(&rest[..len]).map(str::to_ascii_lowercase);
    let Some(text) = text.filter(|_| !rest[..len].contains(folds)) else {
        return (Some(Kind::Unknown), len);
    };
    let after = &rest[len..];
    if after.starts_with('\'') && matches!(text.as_str(), "e" | "b" | "x" | "n") {
        return (Some(Kind::Literal), len + string_len(after, text == "e"));
    }
    let escaped = match after.get(..2).filter(|_| text == "u") {
        Some("&\"") => Some(Kind::Unknown),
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
    let inner = rest[1..len].strip_suffix('"');
    let inner = inner.map(|inner| inner.replace("\"\"", "\""));
    let kind = match inner.as_deref().and_then(cut) {
        Some(text) => Kind::Name(Name {
            text: text.to_owned(),
            quoted: true,
        }),
        None => Kind::Unknown,
    };
    (Some(kind), len)
}

/// `name` as long as Postgres reads it. `None` when that depends on how many
/// bytes its characters take in the encoding of the database.
fn cut(name: &str) -> Option<&str> {
    if name.len() <= NAME_BYTES {
        return Some(name);
    }
    name.get(..NAME_BYTES).filter(|_| name.is_ascii())
}

/// `$1`, `$tag$ … $tag$`, or a lone `$`.
fn dollar(rest: &str) -> (Option<Kind>, usize) {
    let digits = prefix_len(&rest[1..], |c| c.is_ascii_digit());
    if digits > 0 {
        let number = rest[1..=digits].parse().unwrap_or(0);
        return (Some(Kind::Param(number)), 1 + digits);
    }
    let tag = 1 + prefix_len(&rest[1..], |c| is_of_name(c) && c != '$');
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
pub(in super::super) mod tests;
