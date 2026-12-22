//! A name in a permissions document.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::exec::answer_memory::{AnswerMemory, Checkpoint};
use crate::exec::weight::buffer;

/// A posted one is charged before it is copied out of the body: one can be as
/// long as the body, and one grant can list all the names a body has room for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Name(pub(super) String);

impl Name {
    /// Beside its text: its places in a list that is being doubled. In a tree
    /// it takes less.
    pub(super) const PLACES: usize = 3 * size_of::<Self>();

    pub(super) fn bytes(&self) -> usize {
        Self::PLACES + buffer(self.0.capacity())
    }
}

impl<'de> Deserialize<'de> for Name {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Text;

        impl Visitor<'_> for Text {
            type Value = Name;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Name, E> {
                AnswerMemory::charge(Name::PLACES + buffer(text.len()))
                    .map_err(|_| E::custom("no memory for the names"))?;
                Ok(Name(text.to_owned()))
            }
        }

        deserializer.deserialize_str(Text)
    }
}

/// Names that count once each. The charge of a repeated one goes with it.
pub(super) fn distinct<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeSet<Name>, D::Error> {
    struct Names;

    impl<'de> Visitor<'de> for Names {
        type Value = BTreeSet<Name>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of strings")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut names: A) -> Result<Self::Value, A::Error> {
            let mut kept = BTreeSet::new();
            loop {
                let before = Checkpoint::here();
                let Some(name) = names.next_element()? else {
                    return Ok(kept);
                };
                if !kept.insert(name) {
                    before.restore();
                }
            }
        }
    }

    deserializer.deserialize_seq(Names)
}
