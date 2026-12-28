//! From what the catalog answered to what the caller is told: a few names to
//! try instead, as SQL would spell them, and a sentence or two of what is
//! known. What the statement leaves open is not guessed at: a wrong name sends
//! the caller into the next refusal.

use super::super::super::rejection::Given;
use super::casts::call;
use super::lookup::{Column, Entry, Named};
use super::names::{MAX_LISTED, folded, list, nearest, needs_quotes};
use super::nearness::Typed;
use super::scan::{Name, Token};
use super::statement::{Source, Statement};
use super::trouble::{Operands, Trouble};

/// Tables whose columns are listed, or columns whose type is told.
pub(super) const MAX_FACTS: usize = 4;
/// A shorter name is one letter off too many others.
const SLIP_LETTERS: usize = 5;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Advice {
    pub(super) near_misses: Vec<String>,
    pub(super) hints: Vec<String>,
}

pub(super) fn advise(trouble: &Trouble, statement: &Statement, found: &[Entry]) -> Advice {
    let catalog = Catalog { statement, found };
    // `USING` and `NATURAL` merge columns: a bare name can mean the merged one.
    // That of a `DELETE` has no parenthesis behind it, and merges nothing.
    let merges =
        |pair: &[Token]| pair[0].is("natural") || pair[0].is("using") && pair[1].is_symbol('(');
    match trouble {
        Trouble::Ambiguous { .. } | Trouble::NoColumn { of: None, .. }
            if statement.tokens.windows(2).any(merges) =>
        {
            Advice::default()
        }
        Trouble::NoRelation { schema, name } => catalog.relation(schema.as_deref(), name),
        Trouble::NotInFrom { called } => catalog.not_in_from(called),
        Trouble::NoColumn { of, name } => catalog.column(of.as_deref(), name),
        Trouble::Ambiguous { name } => catalog.ambiguous(name),
        Trouble::NoFunction { name, arguments } => catalog.function(name, arguments),
        Trouble::Mismatch(operands) => catalog.mismatch(operands),
        Trouble::BadLiteral(operands) => catalog.bad_literal(operands),
    }
}

pub(super) struct Catalog<'a> {
    pub(super) statement: &'a Statement,
    pub(super) found: &'a [Entry],
}

impl Catalog<'_> {
    fn relation(&self, schema: Option<&str>, typed: &str) -> Advice {
        let meant = Typed::new(typed);
        // The statement's own come first, which only a bare name can mean.
        let ctes = self.statement.ctes.iter().filter(|_| schema.is_none());
        let ctes = ctes.filter_map(|cte| Some(((meant.rank(&cte.text)?, false), cte.spelled())));
        let elsewhere = |named: &Named| schema.is_some_and(|schema| named.schema != schema);
        let near = self.named().filter_map(|relation| {
            let rank = meant.rank(&relation.name)?;
            Some(((rank, elsewhere(relation)), relation.spelled.clone()))
        });
        let near_misses = nearest(ctes.chain(near).collect());
        let hints = match near_misses.first() {
            Some(first) if folded(typed, first) => vec![needs_quotes(first)],
            Some(_) => Vec::new(),
            None => self.listed(),
        };
        Advice { near_misses, hints }
    }

    /// Every relation there is, when those are few.
    fn listed(&self) -> Vec<String> {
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
            1..=MAX_LISTED => vec![format!("the relations here: {}", list(listed, 1))],
            _ => Vec::new(),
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
            hints: vec![format!(
                "FROM names: {}",
                list(names.iter().map(String::as_str), 1)
            )],
        }
    }

    fn column(&self, of: Option<&str>, typed: &Name) -> Advice {
        let sources = &self.statement.sources;
        if of.is_some_and(|of| !sources.iter().any(|source| source.called.text == of)) {
            // The server knows what that is, the reading of the statement
            // does not.
            return Advice::default();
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
            // Of several tables another can have the name too, one the role
            // does not see among them.
            let spelled = if sources.len() == 1 {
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
        Advice { near_misses, hints }
    }

    /// What is known of the columns of the table `of` names, or of each the
    /// query reads; of tables nothing once the answer is `certain`.
    fn columns_listed(&self, of: Option<&str>, certain: bool) -> Vec<String> {
        let sources = self.statement.sources.iter().enumerate();
        let told: Vec<(usize, &Source)> = sources
            .filter(|(_, source)| source.is_meant(of))
            .filter(|(_, source)| !certain || source.relation.is_none())
            .take(MAX_FACTS)
            .collect();
        let mut hints = Vec::new();
        for (at, source) in &told {
            let called = source.called.spelled();
            let of_it = self.columns().filter(|(_, column)| column.source == *at);
            let names: Vec<&str> = of_it.map(|(_, column)| column.spelled.as_str()).collect();
            if source.relation.is_none() {
                hints.push(format!(
                    "{called} is a CTE, subquery or function: it has only the columns that returns"
                ));
            } else if !names.is_empty() {
                hints.push(format!("{called} has {}", list(names, told.len())));
            }
        }
        hints
    }

    /// Nothing when one that could be meant is not known: the caller would take
    /// those told for all there are, and read another column than it meant.
    fn ambiguous(&self, name: &str) -> Advice {
        let mut sources = self.statement.sources.iter();
        let named = self.columns().filter(|(_, column)| column.name == name);
        let near = named.map(|(source, column)| (column.source, qualified(source, column)));
        let near: Vec<(usize, String)> = near.collect();
        if near.len() < 2 || sources.any(|source| source.relation.is_none()) {
            return Advice::default();
        }
        Advice {
            near_misses: nearest(near),
            hints: Vec::new(),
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
                hints: Vec::new(),
            };
        }
        let mut hints = self.types(arguments);
        if let Some(Given::Arguments(given)) = self.given(arguments) {
            let named: Vec<&str> = signatures.iter().map(|(_, name)| name.as_str()).collect();
            hints.extend(call(given, &named, &self.spelled_arguments()));
        }
        Advice {
            near_misses: nearest(signatures),
            hints,
        }
    }

    /// The arguments of the function refused.
    fn spelled_arguments(&self) -> Vec<Option<String>> {
        let statement = self.statement;
        let open = statement.refused.map(|at| statement.chain(at).1);
        open.map_or(Vec::new(), |open| statement.spelled_arguments(open))
    }

    fn named(&self) -> impl Iterator<Item = &Named> {
        self.found.iter().filter_map(|entry| match entry {
            Entry::Near(named) => Some(named),
            _ => None,
        })
    }

    /// The columns of the tables read, each with the one it is of.
    pub(super) fn columns(&self) -> impl Iterator<Item = (&Source, &Column)> {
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
