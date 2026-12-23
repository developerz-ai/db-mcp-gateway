use super::*;

mod attribute_notation;
mod bounds;
mod budget;
mod denied_families;
mod denied_functions;
mod denied_relations;
mod lexer_agreement;
mod lexical;
mod memory;
mod messages;
mod read_only;
mod show;
mod single_statement;
mod whole_text;
mod write_access;

/// A [`GuardError`] without its place, which most tests leave open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Refusal {
    Parse(Option<Near>),
    TooDeep,
    Empty,
    MultiStatement(usize),
    NotAllowed(&'static str),
    Unreadable(&'static str),
    Locking,
    WriteInReadPath(&'static str),
    SelectInto,
    ExplainAnalyze,
    ExplainAnalyzeWrite,
    ExplainShow,
    UnicodeEscapedIdentifier,
    AmbiguousTokens(&'static str),
    TooComplex { limit: usize, what: &'static str },
    TooMuchWork { limit: usize },
    DeniedRelation(&'static str),
    DeniedFunction(&'static str),
    DeniedAttribute(&'static str),
}

impl From<GuardError> for Refusal {
    fn from(refused: GuardError) -> Self {
        match refused {
            GuardError::Parse(stopped) => Self::Parse(stopped.map(|near| near.part)),
            GuardError::TooDeep => Self::TooDeep,
            GuardError::Empty => Self::Empty,
            GuardError::MultiStatement(count) => Self::MultiStatement(count.part),
            GuardError::NotAllowed(word) => Self::NotAllowed(word),
            GuardError::Unreadable(what) => Self::Unreadable(what),
            GuardError::Locking => Self::Locking,
            GuardError::WriteInReadPath(kind) => Self::WriteInReadPath(kind.part),
            GuardError::SelectInto => Self::SelectInto,
            GuardError::ExplainAnalyze => Self::ExplainAnalyze,
            GuardError::ExplainAnalyzeWrite => Self::ExplainAnalyzeWrite,
            GuardError::ExplainShow => Self::ExplainShow,
            GuardError::UnicodeEscapedIdentifier(_) => Self::UnicodeEscapedIdentifier,
            GuardError::AmbiguousTokens(rewrite) => Self::AmbiguousTokens(rewrite.part),
            GuardError::TooComplex { limit, what } => Self::TooComplex { limit, what },
            GuardError::TooMuchWork { limit } => Self::TooMuchWork { limit },
            GuardError::DeniedRelation(name) => Self::DeniedRelation(name.part),
            GuardError::DeniedFunction(call) => match call.part {
                Call::Named(name) | Call::OrAlias(name) => Self::DeniedFunction(name),
                Call::AfterADot(name) => Self::DeniedAttribute(name),
            },
        }
    }
}

fn check_sql(sql: &str, access: Access) -> Result<(), Refusal> {
    super::check_sql(sql, access).map_err(Refusal::from)
}

fn is_read_only(sql: &str) -> Result<(), Refusal> {
    check_sql(sql, Access::ReadOnly)
}

/// The refusal as the caller gets it.
fn refused(sql: &str) -> GuardError {
    super::is_read_only(sql).expect_err("refused")
}

fn ok(sql: &str) {
    assert!(
        is_read_only(sql).is_ok(),
        "expected `{sql}` to be allowed, got {:?}",
        is_read_only(sql)
    );
}

fn rejected(sql: &str, want: Refusal) {
    let got = is_read_only(sql);
    assert_eq!(
        got,
        Err(want.clone()),
        "expected `{sql}` rejected as {want:?}, got {got:?}"
    );
}

fn rejected_not_allowed(sql: &str, kind: &str) {
    match is_read_only(sql) {
        Err(Refusal::NotAllowed(got)) => assert_eq!(got, kind, "for `{sql}`"),
        other => panic!("expected NotAllowed({kind}) for `{sql}`, got {other:?}"),
    }
}
