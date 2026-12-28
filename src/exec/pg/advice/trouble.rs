//! What a rejection says is wrong with the statement, in the terms the
//! catalog can be asked in.

use super::super::super::rejection::{DbRejection, Given, RaisedBy};
use super::super::redact::name_at;
use super::lookup;
use super::scan::{Kind, Name};
use super::statement::{Chain, Statement};

/// The names around the place the server pointed at, and whether a `$n`
/// stands among them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Operands {
    pub(super) names: Vec<Chain>,
    pub(super) param: bool,
    /// The types the server names for them.
    pub(super) given: Option<Given>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Trouble {
    /// No relation of this name — in `schema`, when it was qualified.
    NoRelation {
        schema: Option<String>,
        name: String,
    },
    /// A name qualified by something `FROM` does not list.
    NotInFrom { called: String },
    /// No column of this name — in `of`, when it was qualified.
    NoColumn { of: Option<String>, name: Name },
    /// Several relations have a column of this name.
    Ambiguous { name: String },
    /// No function of this name takes these arguments.
    NoFunction { name: String, arguments: Operands },
    /// The operator has no form for these types, they do not match, or there
    /// is no cast from the one to the other.
    Mismatch(Operands),
    /// A literal its type does not read.
    BadLiteral(Operands),
}

impl Trouble {
    /// `None` when `rejection` of `sql`, read as `statement`, is one nothing
    /// here can help with. A name counts only where `redact` would repeat
    /// it: an error over row data points at no name the caller chose, and
    /// neither it nor the catalog's answer may tell what the row held.
    ///
    /// Nor with a statement that is not certain to be read here as Postgres
    /// reads it: a hint that is wrong is worse than none, and a name that is
    /// taken for another can be one the role may not see.
    pub(super) fn of(rejection: &DbRejection, statement: &Statement, sql: &str) -> Option<Self> {
        let mut tokens = statement.tokens.iter();
        if tokens.any(|token| token.kind == Kind::Unknown) {
            return None;
        }
        let (position, at) = (rejection.position()?, statement.refused?);
        let (sqlstate, raised_by) = (rejection.sqlstate(), rejection.raised_by());
        let operands = |(names, param)| Operands {
            names,
            param,
            given: rejection.given().cloned(),
        };
        match sqlstate {
            "42883" | "42804" | "42846" if raised_by != RaisedBy::FunctionCall => {
                return Some(Self::Mismatch(operands(statement.operands(at))));
            }
            "22P02" | "22007" | "22008" => {
                return Some(Self::BadLiteral(operands(statement.operands(at))));
            }
            _ => {}
        }
        name_at(sqlstate, sql, position)?;
        let (mut parts, after) = statement.chain(at);
        let name = parts.pop()?;
        let of = parts.pop().map(|name| name.text);
        match sqlstate {
            // `x.*` has no last part to take off.
            "42P01" if raised_by == RaisedBy::MissingFromEntry => Some(Self::NotInFrom {
                called: of.unwrap_or(name.text),
            }),
            "42P01" => Some(Self::NoRelation {
                schema: of,
                name: name.text,
            }),
            "42703" => Some(Self::NoColumn { of, name }),
            "42702" => Some(Self::Ambiguous { name: name.text }),
            "42883" => Some(Self::NoFunction {
                name: name.text,
                arguments: operands(statement.arguments(after)),
            }),
            _ => None,
        }
    }

    /// The catalog queries that answer it; none when the statement itself
    /// says enough, or names nothing that can be asked for.
    pub(super) fn questions(&self, statement: &Statement) -> Vec<String> {
        let columns = || lookup::columns(&statement.sources);
        let seen = |of: &Operands| of.given.as_ref().and_then(|_| lookup::all_seen(statement));
        match self {
            Self::NoRelation { schema, name } => lookup::relations(schema.as_deref(), name),
            Self::NotInFrom { .. } => Vec::new(),
            Self::NoColumn { .. } | Self::Ambiguous { .. } => columns().into_iter().collect(),
            // The answers most likely to be of use come first.
            Self::NoFunction { name, arguments } => [
                lookup::signatures(name),
                seen(arguments),
                columns().filter(|_| !arguments.names.is_empty()),
                lookup::functions(name),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::Mismatch(operands) => [
                seen(operands),
                columns().filter(|_| !operands.names.is_empty()),
            ]
            .into_iter()
            .flatten()
            .collect(),
            Self::BadLiteral(operands) => {
                let asked = columns().filter(|_| !operands.names.is_empty());
                asked.into_iter().collect()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trouble(sqlstate: &str, raised_by: &str, sql: &str, marker: &str) -> Option<Trouble> {
        let position = sql.find(marker).map(|at| at + 1);
        let rejection = DbRejection::new(sqlstate, "m", "app")
            .with_position(position)
            .with_raised_by(Some(raised_by));
        Trouble::of(
            &rejection,
            &Statement::read(sql, position.unwrap_or(0)),
            sql,
        )
    }

    #[test]
    fn a_missing_from_entry_is_not_a_missing_relation() {
        for (sql, marker) in [
            ("SELECT o.id FROM orders", "o.id"),
            ("SELECT o.* FROM orders", "o.*"),
            ("SELECT app.o.id FROM orders", "app"),
        ] {
            let called = "o".to_owned();
            assert_eq!(
                trouble("42P01", "errorMissingRTE", sql, marker),
                Some(Trouble::NotInFrom { called }),
                "{sql}"
            );
        }
        let sql = "SELECT id FROM app.ordres";
        assert_eq!(
            trouble("42P01", "parserOpenTable", sql, "app"),
            Some(Trouble::NoRelation {
                schema: Some("app".to_owned()),
                name: "ordres".to_owned(),
            })
        );
    }

    #[test]
    fn a_function_brings_the_columns_it_is_called_with() {
        let sql = "SELECT round(avg(o.total) FILTER (WHERE o.paid), 2), other FROM orders o";
        let Some(Trouble::NoFunction { name, arguments }) =
            trouble("42883", "ParseFuncOrColumn", sql, "round")
        else {
            panic!("a function");
        };
        assert_eq!(name, "round");
        let names = arguments.names.iter();
        let names: Vec<String> = names
            .map(|chain| {
                chain
                    .iter()
                    .map(Name::spelled)
                    .collect::<Vec<_>>()
                    .join(".")
            })
            .collect();
        assert!(names.contains(&"o.total".to_owned()), "{names:?}");
        assert!(!names.contains(&"other".to_owned()), "{names:?}");
    }

    /// Wherever that stands: nothing is said about any other name either.
    #[test]
    fn a_statement_that_is_not_known_to_the_end_is_no_trouble() {
        for sql in [
            r#"SELECT emial, U&"n\0061me" FROM users"#,
            r#"SELECT emial FROM users WHERE (NULL::hr.U&"p\0061y").salary = 1"#,
            "SELECT emial, Émile FROM users",
            "SELECT emial, 1st FROM users",
            "SELECT emial \u{1} FROM users",
        ] {
            assert_eq!(trouble("42703", "errorMissingColumn", sql, "emial"), None);
        }
        let sql = "SELECT emial, émile🙂 FROM users";
        assert!(trouble("42703", "errorMissingColumn", sql, "emial").is_some());
    }

    /// Without a position, or on a cast's operand, the error came from row
    /// data: nothing is asked.
    #[test]
    fn an_error_over_row_data_is_no_trouble_of_the_statements() {
        let sql = "SELECT email::regclass FROM users";
        assert_eq!(trouble("42P01", "parserOpenTable", sql, "nowhere"), None);
        assert_eq!(trouble("42P01", "parserOpenTable", sql, "email"), None);
        assert_eq!(trouble("23505", "x", sql, "email"), None);
    }
}
