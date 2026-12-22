//! What a rejection says is wrong with the statement, in the terms the
//! catalog can be asked in.

use super::super::super::rejection::{DbRejection, RaisedBy};
use super::super::redact::name_at;
use super::lookup;
use super::nearness::max_distance;
use super::statement::Statement;

/// The names around the place the server pointed at, and whether a `$n`
/// stands among them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Operands {
    pub(super) names: Vec<Vec<String>>,
    pub(super) param: bool,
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
    NoColumn {
        of: Option<String>,
        name: String,
        quoted: bool,
    },
    /// Several relations have a column of this name.
    Ambiguous { name: String },
    /// No function of this name takes these arguments.
    NoFunction { name: String, arguments: Operands },
    /// The operator has no form for these types, or they do not match.
    Mismatch(Operands),
    /// A literal its type does not read.
    BadLiteral(Operands),
}

impl Trouble {
    /// `None` when `rejection` of `sql`, read as `statement`, is one nothing
    /// here can help with. A name counts only where `redact` would repeat
    /// it: an error over row data points at no name the caller chose, and
    /// neither it nor the catalog's answer may tell what the row held.
    pub(super) fn of(rejection: &DbRejection, statement: &Statement, sql: &str) -> Option<Self> {
        let position = rejection.position()?;
        let at = statement.token_at(sql, position)?;
        let (sqlstate, raised_by) = (rejection.sqlstate(), rejection.raised_by());
        let operands = |(names, param)| Operands { names, param };
        match sqlstate {
            "42883" | "42804" if raised_by != RaisedBy::FunctionCall => {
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
        match sqlstate {
            // `x.*` has no last part to take off.
            "42P01" if raised_by == RaisedBy::MissingFromEntry => Some(Self::NotInFrom {
                called: parts.pop().unwrap_or(name),
            }),
            "42P01" => Some(Self::NoRelation {
                schema: parts.pop(),
                name,
            }),
            "42703" => Some(Self::NoColumn {
                of: parts.pop(),
                name,
                quoted: statement.is_quoted(after - 1),
            }),
            "42702" => Some(Self::Ambiguous { name }),
            "42883" => Some(Self::NoFunction {
                name,
                arguments: operands(statement.arguments(after)),
            }),
            _ => None,
        }
    }

    /// The catalog queries that answer it; none when the statement itself
    /// says enough, or names nothing that can be asked for.
    pub(super) fn questions(&self, statement: &Statement) -> Vec<String> {
        let columns = || lookup::columns(&statement.sources);
        let asked = match self {
            Self::NoRelation { .. } => [Some(lookup::relations()), None],
            Self::NotInFrom { .. } => [None, None],
            Self::NoColumn { .. } | Self::Ambiguous { .. } => [columns(), None],
            Self::NoFunction { name, arguments } => [
                lookup::functions(name, max_distance(name)),
                (!arguments.names.is_empty()).then(columns).flatten(),
            ],
            Self::Mismatch(operands) | Self::BadLiteral(operands) => {
                [(!operands.names.is_empty()).then(columns).flatten(), None]
            }
        };
        asked.into_iter().flatten().collect()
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
        Trouble::of(&rejection, &Statement::read(sql), sql)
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
        assert!(arguments.names.contains(&vec!["o".into(), "total".into()]));
        assert!(!arguments.names.contains(&vec!["other".into()]));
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
