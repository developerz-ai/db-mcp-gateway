//! From what the catalog answered to what the caller is told: a few names to
//! try instead, as SQL would spell them, and a sentence or two of what is
//! known.

use super::lookup::{Column, Entry, Relation};
use super::names::{MAX_LISTED, folded, list, nearest, needs_quotes, spell};
use super::nearness::rank;
use super::statement::{Source, Statement};
use super::trouble::{Operands, Trouble};

/// Tables whose columns are listed, or columns whose type is told.
const MAX_FACTS: usize = 4;
/// A shorter name is one letter off too many others.
const SLIP_LETTERS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Advice {
    pub(super) near_misses: Vec<String>,
    pub(super) hint: String,
}

pub(super) fn advise(trouble: &Trouble, statement: &Statement, found: &[Entry]) -> Advice {
    let catalog = Catalog { statement, found };
    match trouble {
        Trouble::NoRelation { schema, name } => catalog.relation(schema.as_deref(), name),
        Trouble::NotInFrom { called } => catalog.not_in_from(called),
        Trouble::NoColumn { of, name, quoted } => catalog.column(of.as_deref(), name, *quoted),
        Trouble::Ambiguous { name } => catalog.ambiguous(name),
        Trouble::NoFunction { name, arguments } => catalog.function(name, arguments),
        Trouble::Mismatch(operands) => catalog.mismatch(operands),
        Trouble::BadLiteral(operands) => catalog.bad_literal(operands),
    }
}

struct Catalog<'a> {
    statement: &'a Statement,
    found: &'a [Entry],
}

impl Catalog<'_> {
    fn relation(&self, schema: Option<&str>, typed: &str) -> Advice {
        let relations = || {
            self.found.iter().filter_map(|entry| match entry {
                Entry::Relation(relation) => Some(relation),
                _ => None,
            })
        };
        let elsewhere =
            |relation: &Relation| schema.is_some_and(|schema| relation.schema != schema);
        let near = relations().filter_map(|relation| {
            let rank = rank(typed, &relation.name)?;
            Some(((rank, elsewhere(relation)), relation.spelled.clone()))
        });
        let near_misses = nearest(near.collect());
        let hint = match near_misses.first() {
            Some(first) if folded(typed, first) => needs_quotes(first),
            Some(_) => String::new(),
            None => {
                // The schema that was asked, or all when it holds none.
                let mut listed: Vec<&Relation> = relations().filter(|r| !elsewhere(r)).collect();
                if listed.is_empty() {
                    listed = relations().collect();
                }
                match listed.len() {
                    0 => String::new(),
                    1..=MAX_LISTED => {
                        let names = listed.iter().map(|relation| relation.spelled.as_str());
                        format!("the relations here: {}", list(names))
                    }
                    _ => "nothing here is named like it; describe_schema with `search` finds a \
                          table by part of its name or of a column's"
                        .to_owned(),
                }
            }
        };
        Advice { near_misses, hint }
    }

    fn not_in_from(&self, called: &str) -> Advice {
        let sources = self.statement.sources.iter().map(Source::called);
        let mut listed: Vec<&str> = sources.collect();
        listed.extend(self.statement.derived.iter().map(String::as_str));
        let near = listed
            .iter()
            .filter_map(|name| Some((rank(called, name)?, spell(name))))
            .collect();
        let names: Vec<String> = listed.iter().map(|name| spell(name)).collect();
        let hint = match names.is_empty() {
            true => String::new(),
            false => format!("FROM names: {}", list(names.iter().map(String::as_str))),
        };
        Advice {
            near_misses: nearest(near),
            hint,
        }
    }

    fn column(&self, of: Option<&str>, typed: &str, quoted: bool) -> Advice {
        let mut near = Vec::new();
        for column in self.columns() {
            let Some(rank) = rank(typed, &column.name) else {
                continue;
            };
            let here = of.is_none_or(|of| self.called(column) == of);
            // The very name on another table beats a guess on this one.
            let class = match (rank, here) {
                (0, true) => 0,
                (0, false) => 1,
                (_, true) => 2,
                (_, false) => 3,
            };
            let spelled = if here && !self.is_shared(&column.name) {
                column.spelled.clone()
            } else {
                self.qualified(column)
            };
            near.push(((class, rank), spelled));
        }
        // One letter off a word is a slip of the pen, not a guess: its table's
        // columns would only be noise.
        let certain = near.iter().any(|((class, rank), _)| {
            *class < 2 || (*rank <= 1 && typed.chars().count() >= SLIP_LETTERS)
        });
        let near_misses = nearest(near);
        let mut hints = Vec::new();
        if let Some(first) = near_misses.first().filter(|first| folded(typed, first)) {
            hints.push(needs_quotes(first));
        }
        if quoted && !certain {
            hints.push(
                "double quotes name a column; a string is written in single quotes".to_owned(),
            );
        }
        if of.is_none() && !certain && self.statement.names_output(typed) {
            hints.push(format!(
                "{} is an output name, which WHERE and HAVING cannot use: repeat its expression \
                 there, or filter in an outer SELECT",
                spell(typed)
            ));
        }
        match of.filter(|of| self.statement.derived.iter().any(|name| name == of)) {
            Some(of) => hints.push(format!(
                "{} is a CTE, subquery or function: it has only the columns that returns",
                spell(of)
            )),
            None if !certain => hints.extend(self.columns_listed(of)),
            None => {}
        }
        Advice {
            near_misses,
            hint: hints.join("; "),
        }
    }

    /// The columns of the table `of` names, or of each the statement reads.
    fn columns_listed(&self, of: Option<&str>) -> Vec<String> {
        let sources = self.statement.sources.iter().enumerate();
        sources
            .filter(|(_, source)| of.is_none_or(|of| source.called() == of))
            .filter_map(|(at, source)| {
                let of_it = self.columns().filter(|column| column.source == at);
                let names: Vec<&str> = of_it.map(|column| column.spelled.as_str()).collect();
                (!names.is_empty())
                    .then(|| format!("{} has {}", spell(source.called()), list(names.into_iter())))
            })
            .take(MAX_FACTS)
            .collect()
    }

    fn ambiguous(&self, name: &str) -> Advice {
        let named = self.columns().filter(|column| column.name == name);
        let near = named.map(|column| (column.source, self.qualified(column)));
        Advice {
            near_misses: nearest(near.collect()),
            hint: String::new(),
        }
    }

    fn function(&self, typed: &str, arguments: &Operands) -> Advice {
        let functions = || {
            self.found.iter().filter_map(|entry| match entry {
                Entry::Function { signature, name } => Some((signature, name)),
                _ => None,
            })
        };
        let signatures: Vec<(usize, String)> = functions()
            .filter(|(_, name)| *name == typed)
            .map(|(signature, _)| (0, signature.clone()))
            .collect();
        if signatures.is_empty() {
            let near = functions().filter_map(|(_, name)| Some((rank(typed, name)?, spell(name))));
            return Advice {
                near_misses: nearest(near.collect()),
                hint: String::new(),
            };
        }
        Advice {
            near_misses: nearest(signatures),
            hint: self.types(arguments).join("; "),
        }
    }

    fn mismatch(&self, operands: &Operands) -> Advice {
        let mut hints = self.types(operands);
        if operands.param {
            let to = self.named(operands).next();
            let to = to.map_or("uuid", |(_, column)| column.data_type.as_str());
            hints.push(format!(
                "a string in `params` is bound as text: cast its placeholder, as in $1::{to}"
            ));
        }
        Advice {
            near_misses: Vec::new(),
            hint: hints.join("; "),
        }
    }

    fn bad_literal(&self, operands: &Operands) -> Advice {
        let labels = self.named(operands).filter_map(|(called, column)| {
            let labels = column.labels.as_ref()?;
            Some(format!("{called} takes {labels}"))
        });
        let labels: Vec<String> = labels.take(MAX_FACTS).collect();
        let hints = if labels.is_empty() {
            self.types(operands)
        } else {
            labels
        };
        Advice {
            near_misses: Vec::new(),
            hint: hints.join("; "),
        }
    }

    fn types(&self, operands: &Operands) -> Vec<String> {
        self.named(operands)
            .map(|(called, column)| format!("{called} is {}", column.data_type))
            .take(MAX_FACTS)
            .collect()
    }

    /// The columns `operands` name, each with the name it goes by there.
    fn named(&self, operands: &Operands) -> impl Iterator<Item = (String, &Column)> {
        operands.names.iter().filter_map(|name| {
            let (last, of) = name.split_last()?;
            let column = self.columns().find(|column| {
                column.name == *last && of.last().is_none_or(|of| self.called(column) == of)
            })?;
            let parts: Vec<String> = name.iter().map(|part| spell(part)).collect();
            Some((parts.join("."), column))
        })
    }

    fn columns(&self) -> impl Iterator<Item = &Column> {
        self.found.iter().filter_map(|entry| match entry {
            Entry::Column(column) => Some(column),
            _ => None,
        })
    }

    /// What the statement calls the table `column` is of.
    fn called(&self, column: &Column) -> &str {
        let source = self.statement.sources.get(column.source);
        source.map_or("", Source::called)
    }

    fn qualified(&self, column: &Column) -> String {
        format!("{}.{}", spell(self.called(column)), column.spelled)
    }

    /// Whether several of the tables read have a column `name`.
    fn is_shared(&self, name: &str) -> bool {
        self.columns().filter(|column| column.name == name).count() > 1
    }
}

#[cfg(test)]
#[path = "suggest_tests.rs"]
mod tests;
