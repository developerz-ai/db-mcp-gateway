//! From what the catalog answered to what the caller is told: a few names to
//! try instead, as SQL would spell them, and a sentence or two of what is
//! known. What the statement leaves open is not guessed at: a wrong name sends
//! the caller into the next refusal.

use std::collections::HashMap;

use super::lookup::{Column, Entry, Named};
use super::names::{MAX_LISTED, folded, list, nearest, needs_quotes};
use super::nearness::Typed;
use super::scan::Name;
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
        Trouble::NoColumn { of, name } => catalog.column(of.as_deref(), name),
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
        let meant = Typed::new(typed);
        let elsewhere = |named: &Named| schema.is_some_and(|schema| named.schema != schema);
        let near = self.named().filter_map(|relation| {
            let rank = meant.rank(&relation.name)?;
            Some(((rank, elsewhere(relation)), relation.spelled.clone()))
        });
        let near_misses = nearest(near.collect());
        let hint = match near_misses.first() {
            Some(first) if folded(typed, first) => needs_quotes(first),
            Some(_) => String::new(),
            None => self.listed(),
        };
        Advice { near_misses, hint }
    }

    /// Every relation there is, when those are few.
    fn listed(&self) -> String {
        let mut listed: Vec<&str> = self
            .found
            .iter()
            .filter_map(|entry| match entry {
                Entry::Listed(spelled) => Some(spelled.as_str()),
                _ => None,
            })
            .collect();
        listed.sort_unstable();
        match listed.len() {
            1..=MAX_LISTED => format!("the relations here: {}", list(listed.into_iter())),
            _ => String::new(),
        }
    }

    fn not_in_from(&self, called: &str) -> Advice {
        let sources = &self.statement.sources;
        // It stands there, out of reach of this place: the server says so.
        if sources.is_empty() || sources.iter().any(|source| source.called.text == called) {
            return Advice::default();
        }
        let meant = Typed::new(called);
        let near = sources
            .iter()
            .filter_map(|source| Some((meant.rank(&source.called.text)?, source.called.spelled())))
            .collect();
        let names: Vec<String> = sources.iter().map(|s| s.called.spelled()).collect();
        Advice {
            near_misses: nearest(near),
            hint: format!("FROM names: {}", list(names.iter().map(String::as_str))),
        }
    }

    fn column(&self, of: Option<&str>, typed: &Name) -> Advice {
        let sources = &self.statement.sources;
        if of.is_some_and(|of| !sources.iter().any(|source| source.called.text == of)) {
            // The server knows what that is, the reading of the statement
            // does not.
            return Advice::default();
        }
        let mut tables: HashMap<&str, usize> = HashMap::new();
        for (_, column) in self.columns() {
            *tables.entry(&column.name).or_default() += 1;
        }
        let meant = Typed::new(&typed.text);
        let mut near = Vec::new();
        for (source, column) in self.columns() {
            let Some(rank) = meant.rank(&column.name) else {
                continue;
            };
            let here = source.is_meant(of);
            // The very name on another table beats a guess on this one.
            let class = match (rank, here) {
                (0, true) => 0,
                (0, false) => 1,
                (_, true) => 2,
                (_, false) => 3,
            };
            let shared = tables.get(column.name.as_str()).is_some_and(|of| *of > 1);
            let spelled = if here && !shared {
                column.spelled.clone()
            } else {
                qualified(source, column)
            };
            near.push(((class, rank), spelled));
        }
        // One letter off a word is a slip of the pen, not a guess: its table's
        // columns would only be noise.
        let certain = near.iter().any(|((class, rank), _)| {
            *class < 2 || (*rank <= 1 && typed.text.chars().count() >= SLIP_LETTERS)
        });
        let near_misses = nearest(near);
        let mut hints = Vec::new();
        if let Some(first) = near_misses
            .first()
            .filter(|first| folded(&typed.text, first))
        {
            hints.push(needs_quotes(first));
        }
        if typed.quoted && !certain {
            hints.push(
                "double quotes name a column; a string is written in single quotes".to_owned(),
            );
        }
        if of.is_none() && !certain && self.statement.names_output(&typed.text) {
            hints.push(format!(
                "{} is an output name, which WHERE and HAVING cannot use: repeat its expression \
                 there, or filter in an outer SELECT",
                typed.spelled()
            ));
        }
        if of.is_some() || !certain {
            hints.extend(self.columns_listed(of, certain));
        }
        Advice {
            near_misses,
            hint: hints.join("; "),
        }
    }

    /// What is known of the columns of the table `of` names, or of each the
    /// query reads; of tables nothing once the answer is `certain`.
    fn columns_listed(&self, of: Option<&str>, certain: bool) -> Vec<String> {
        let sources = self.statement.sources.iter().enumerate();
        sources
            .filter(|(_, source)| source.is_meant(of))
            .filter_map(|(at, source)| {
                let called = source.called.spelled();
                if source.relation.is_none() {
                    return Some(format!(
                        "{called} is a CTE, subquery or function: it has only the columns that \
                         returns"
                    ));
                }
                let of_it = self.columns().filter(|(_, column)| column.source == at);
                let names: Vec<&str> = of_it.map(|(_, column)| column.spelled.as_str()).collect();
                (!certain && !names.is_empty())
                    .then(|| format!("{called} has {}", list(names.into_iter())))
            })
            .take(MAX_FACTS)
            .collect()
    }

    fn ambiguous(&self, name: &str) -> Advice {
        let named = self.columns().filter(|(_, column)| column.name == name);
        let near = named.map(|(source, column)| (column.source, qualified(source, column)));
        Advice {
            near_misses: nearest(near.collect()),
            hint: String::new(),
        }
    }

    fn function(&self, typed: &str, arguments: &Operands) -> Advice {
        let signatures: Vec<((), String)> = self
            .found
            .iter()
            .filter_map(|entry| match entry {
                Entry::Signature(signature) => Some(((), signature.clone())),
                _ => None,
            })
            .collect();
        if signatures.is_empty() {
            let meant = Typed::new(typed);
            let near = self
                .named()
                .filter_map(|named| Some((meant.rank(&named.name)?, named.spelled.clone())));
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

    /// What the types are is told, not which of them the placeholder needs:
    /// that is the operator's to say.
    fn mismatch(&self, operands: &Operands) -> Advice {
        let mut hints = self.types(operands);
        if operands.param {
            hints.push(
                "a string in `params` is bound as text: cast its placeholder to the type the \
                 other side needs, as in $1::<type>"
                    .to_owned(),
            );
        }
        Advice {
            near_misses: Vec::new(),
            hint: hints.join("; "),
        }
    }

    fn bad_literal(&self, operands: &Operands) -> Advice {
        let labels = self.operands(operands).filter_map(|(called, column)| {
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
        self.operands(operands)
            .map(|(called, column)| format!("{called} is {}", column.data_type))
            .take(MAX_FACTS)
            .collect()
    }

    /// The columns `operands` name, each with the name it goes by there.
    fn operands(&self, operands: &Operands) -> impl Iterator<Item = (String, &Column)> {
        operands.names.iter().filter_map(|chain| {
            let (last, of) = chain.split_last()?;
            let of = of.last().map(|of| of.text.as_str());
            let (_, column) = self
                .columns()
                .find(|(source, column)| column.name == last.text && source.is_meant(of))?;
            let parts: Vec<String> = chain.iter().map(Name::spelled).collect();
            Some((parts.join("."), column))
        })
    }

    fn named(&self) -> impl Iterator<Item = &Named> {
        self.found.iter().filter_map(|entry| match entry {
            Entry::Near(named) => Some(named),
            _ => None,
        })
    }

    /// The columns of the tables read, each with the one it is of.
    fn columns(&self) -> impl Iterator<Item = (&Source, &Column)> {
        self.found.iter().filter_map(|entry| match entry {
            Entry::Column(column) => Some((self.statement.sources.get(column.source)?, column)),
            _ => None,
        })
    }
}

fn qualified(source: &Source, column: &Column) -> String {
    format!("{}.{}", source.called.spelled(), column.spelled)
}

#[cfg(test)]
#[path = "suggest_tests.rs"]
mod tests;
