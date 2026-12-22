//! A name in a permissions document.

use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};

use crate::exec::answer_memory::AnswerMemory;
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

    fn charged<E: de::Error>(text: &str) -> Result<Self, E> {
        AnswerMemory::charge(Self::PLACES + buffer(text.len()))
            .map_err(|_| E::custom("no memory for the names"))?;
        Ok(Self(text.to_owned()))
    }
}

/// Compared as its text is.
impl Borrow<str> for Name {
    fn borrow(&self) -> &str {
        &self.0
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
                Name::charged(text)
            }
        }

        deserializer.deserialize_str(Text)
    }
}

/// Names that count once each: a repeated one is neither charged nor copied.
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
            while names.next_element_seed(Next(&mut kept))?.is_some() {}
            Ok(kept)
        }
    }

    deserializer.deserialize_seq(Names)
}

/// The next of a list, which goes where the others are.
struct Next<'a>(&'a mut BTreeSet<Name>);

impl<'de> DeserializeSeed<'de> for Next<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl Visitor<'_> for Next<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a string")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<(), E> {
        if !self.0.contains(text) {
            self.0.insert(Name::charged(text)?);
        }
        Ok(())
    }
}
