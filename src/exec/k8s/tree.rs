//! What a cluster sends, as a [`Value`]. As `serde_json` builds one, a pod
//! takes 15 times the size of its text and a Prometheus answer 20: much of it
//! is room in objects and lists of one or two items. Here every buffer is made
//! to measure, which leaves 11 and 12, and paid for by the call before it is
//! made, so that what there is no memory for is never built.

use std::fmt;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Deserializer, Error, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use serde_json::{Map, Value};

use super::ClusterError;
use crate::exec::answer_memory::{AnswerMemory, Full};
use crate::exec::weight::{buffer, object_buffers};

/// What is owed before it is paid: not every string asks the account.
const PAID_AT_BYTES: isize = 64 * 1024;

/// Most objects found in one page. An API that answers all it has may send
/// millions; the places of these few need no account.
pub const PAGE_OBJECTS_MAX: usize = 5001;

/// `json` as a tree, charged to `memory`.
pub fn tree(json: &[u8], memory: Option<&AnswerMemory>) -> Result<Value, ClusterError> {
    let mut bill = Bill {
        memory,
        owed: 0,
        refused: None,
    };
    let mut text = serde_json::Deserializer::from_slice(json);
    let tree = Node(&mut bill).deserialize(&mut text);
    let tree = tree.and_then(|tree| text.end().map(|()| tree));
    bill.pay();
    match bill.refused {
        Some(full) => Err(ClusterError::NoMemory(full)),
        None => tree.map_err(|_| ClusterError::Malformed),
    }
}

/// One page of a list, its objects still text: read one at a time, only what
/// is kept of each has to be held.
#[derive(Debug)]
pub struct Page<'a> {
    pub items: Vec<&'a RawValue>,
    /// Where the next page goes on.
    pub next: Option<String>,
}

impl<'a> Page<'a> {
    pub fn of(json: &'a [u8]) -> Result<Self, ClusterError> {
        #[derive(Deserialize)]
        struct Metadata {
            r#continue: Option<String>,
        }
        #[derive(Deserialize)]
        struct List<'a> {
            metadata: Option<Metadata>,
            #[serde(borrow, deserialize_with = "first_objects")]
            items: Vec<&'a RawValue>,
        }
        let list: List<'a> = serde_json::from_slice(json).map_err(|_| ClusterError::Malformed)?;
        let next = list.metadata.and_then(|metadata| metadata.r#continue);
        Ok(Self {
            next: next.filter(|token| !token.is_empty()),
            items: list.items,
        })
    }
}

/// [`PAGE_OBJECTS_MAX`] objects of a list, the others only read past.
fn first_objects<'de, D: Deserializer<'de>>(list: D) -> Result<Vec<&'de RawValue>, D::Error> {
    struct First;
    impl<'de> Visitor<'de> for First {
        type Value = Vec<&'de RawValue>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut objects = Vec::new();
            while objects.len() < PAGE_OBJECTS_MAX {
                match seq.next_element()? {
                    Some(object) => objects.push(object),
                    None => return Ok(objects),
                }
            }
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(objects)
        }
    }
    list.deserialize_seq(First)
}

/// What a tree comes to.
struct Bill<'m> {
    memory: Option<&'m AnswerMemory>,
    /// Less than nothing where more was given up than taken since.
    owed: isize,
    refused: Option<Full>,
}

impl Bill<'_> {
    /// A buffer of `bytes` instead of one of `before`, about to be made.
    /// Fails once there is no memory for more.
    fn replace<E: Error>(&mut self, before: usize, bytes: usize) -> Result<(), E> {
        self.owed += buffer(bytes).cast_signed() - buffer(before).cast_signed();
        if self.owed.abs() < PAID_AT_BYTES || self.pay() {
            Ok(())
        } else {
            Err(E::custom("no memory"))
        }
    }

    fn pay(&mut self) -> bool {
        let owed = std::mem::take(&mut self.owed);
        if let Some(memory) = self.memory.filter(|_| self.refused.is_none()) {
            match usize::try_from(owed) {
                Ok(more) => self.refused = memory.grow(more).err(),
                Err(_) => memory.shrink(owed.unsigned_abs()),
            }
        }
        self.refused.is_none()
    }

    /// Add `item`, once there is room for it. A list grows as `Vec` lets it,
    /// by as much as it has.
    fn push<T, E: Error>(&mut self, items: &mut Vec<T>, item: T) -> Result<(), E> {
        if items.len() == items.capacity() {
            let more = items.len().max(4);
            let size = size_of::<T>();
            self.replace(items.capacity() * size, (items.len() + more) * size)?;
            items.reserve_exact(more);
        }
        items.push(item);
        Ok(())
    }
}

struct Node<'b, 'm>(&'b mut Bill<'m>);

impl<'de> DeserializeSeed<'de> for Node<'_, '_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Node<'_, '_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E: Error>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E: Error>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E: Error>(self, v: f64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_str<E: Error>(self, v: &str) -> Result<Value, E> {
        self.0.replace(0, v.len())?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        const ITEM: usize = size_of::<Value>();
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(Node(&mut *self.0))? {
            self.0.push::<_, A::Error>(&mut items, item)?;
        }
        self.0
            .replace::<A::Error>(items.capacity() * ITEM, items.len() * ITEM)?;
        items.shrink_to_fit();
        Ok(Value::Array(items))
    }

    /// Its fields are listed first: an object that grows has two buffers, does
    /// not say how large they are, and would have to be copied in the end.
    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        const FIELD: usize = size_of::<(String, Value)>();
        let mut fields = Vec::new();
        while let Some(key) = entries.next_key::<String>()? {
            self.0.replace::<A::Error>(0, key.capacity())?;
            let value = entries.next_value_seed(Node(&mut *self.0))?;
            self.0.push::<_, A::Error>(&mut fields, (key, value))?;
        }
        let (entries, table) = object_buffers(fields.len());
        self.0.replace::<A::Error>(0, entries)?;
        self.0.replace::<A::Error>(0, table)?;
        let listed = fields.capacity() * FIELD;
        let mut map = Map::with_capacity(fields.len());
        map.extend(fields);
        self.0.replace::<A::Error>(listed, 0)?;
        Ok(Value::Object(map))
    }
}

#[cfg(test)]
#[path = "tree_tests.rs"]
mod tests;
