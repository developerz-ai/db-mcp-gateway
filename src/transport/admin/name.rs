//! A name in a list of a permissions document.

use serde::{Deserialize, Serialize};

use crate::exec::answer_memory::AnswerMemory;
use crate::exec::weight::buffer;

/// A posted one is charged as it is read: three bytes of the body can be one,
/// and one grant can list all the names a body has room for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Name(pub(super) String);

impl TryFrom<String> for Name {
    type Error = &'static str;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let name = Self(name);
        AnswerMemory::charge(name.bytes()).map_err(|_| "no memory for the names")?;
        Ok(name)
    }
}

impl Name {
    /// Its three places are those in a list that is being doubled. In a tree
    /// it takes less.
    pub(super) fn bytes(&self) -> usize {
        3 * size_of::<Self>() + buffer(self.0.capacity())
    }
}
