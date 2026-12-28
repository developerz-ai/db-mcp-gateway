//! What is told of the types around an operator, an argument or a literal.

use super::super::super::rejection::Given;
use super::casts::{UNLIKE, mended};
use super::lookup::{Column, Entry};
use super::names::list;
use super::scan::Name;
use super::suggest::{Advice, Catalog, MAX_FACTS};
use super::trouble::Operands;

impl Catalog<'_> {
    /// Without the types the server names, which of them the placeholder needs
    /// is not known: that is the operator's to say.
    pub(super) fn mismatch(&self, operands: &Operands) -> Advice {
        let mut hints = self.types(operands);
        let given = self.given(operands);
        if let Some(given) = given {
            hints.extend(mended(given, &self.statement.sides()));
        } else if matches!(operands.given, Some(Given::Unlike(..))) {
            hints.push(UNLIKE.to_owned());
        } else if operands.param {
            hints.push(
                "a string in `params` is bound as text: cast its placeholder to the type the \
                 other side needs, as in $1::<type>"
                    .to_owned(),
            );
        }
        Advice {
            near_misses: Vec::new(),
            hints,
        }
    }

    pub(super) fn bad_literal(&self, operands: &Operands) -> Advice {
        let labelled: Vec<(String, &Vec<String>)> = self
            .operands(operands)
            .filter_map(|(called, column)| Some((called, column.labels.as_ref()?)))
            .take(MAX_FACTS)
            .collect();
        let takes = |(called, labels): &(String, &Vec<String>)| {
            let labels = list(labels.iter().map(String::as_str), labelled.len());
            format!("{called} takes {labels}")
        };
        Advice {
            near_misses: Vec::new(),
            hints: if labelled.is_empty() {
                self.types(operands)
            } else {
                labelled.iter().map(takes).collect()
            },
        }
    }

    /// The types the server names for `operands`, unless a column among them may
    /// be hidden from the role.
    pub(super) fn given<'o>(&self, operands: &'o Operands) -> Option<&'o Given> {
        let sources = &self.statement.sources;
        let of_a_table = sources.iter().any(|source| source.relation.is_some());
        // Which tables are read is not always certain.
        let seen = operands.names.is_empty()
            || (!sources.is_empty() && !of_a_table)
            || self.found.contains(&Entry::AllSeen);
        operands.given.as_ref().filter(|_| seen)
    }

    pub(super) fn types(&self, operands: &Operands) -> Vec<String> {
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
}
