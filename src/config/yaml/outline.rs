//! Where each item and key of a config file sits. Read by a second parse of
//! the same text, so the schema types stay free of spans no other code wants.

use std::fmt;
use std::path::Path;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_saphyr::{Location, Spanned};

use crate::config::shown_path;

use super::non_leaking_options;

/// The item of the file a failure is about, by its index in each list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    Admin,
    PermissionsStore,
    Server(usize),
    Database(usize, usize),
    Permission(usize),
    Grant(usize, usize),
    ServiceAccount(usize),
    Sink(usize),
    ResultDigest,
}

impl Place {
    /// `permissions[0].grants[2]`: the entries whose message may have to hold a
    /// name back ([`crate::config::shown`]), so the file's line is not all an
    /// operator has. The others name their server, database or section.
    pub fn entry(self) -> Option<String> {
        match self {
            Self::Permission(block) => Some(format!("permissions[{block}]")),
            Self::Grant(block, index) => Some(format!("permissions[{block}].grants[{index}]")),
            Self::ServiceAccount(index) => Some(format!("service_accounts[{index}]")),
            Self::ResultDigest => Some("logging.result_digest".to_owned()),
            Self::Admin
            | Self::PermissionsStore
            | Self::Server(_)
            | Self::Database(..)
            | Self::Sink(_) => None,
        }
    }
}

/// The shape of the file: its keys and lists, and no value of it.
#[derive(Debug, Default)]
pub(super) struct Outline(Node);

#[derive(Debug, Default)]
struct Node {
    at: Option<Location>,
    body: Body,
}

#[derive(Debug, Default)]
enum Body {
    Map(Vec<(Spanned<Key>, Node)>),
    List(Vec<Node>),
    /// A scalar, dropped unread: it may be a credential.
    #[default]
    Leaf,
}

impl Outline {
    /// The schema parse already accepted `text`. Should this one not, a
    /// failure is still reported, with the path alone.
    pub fn read(text: &str) -> Self {
        serde_saphyr::from_str_with_options(text, non_leaking_options())
            .map(Self)
            .unwrap_or_default()
    }

    /// `path:line:column` of `key` at `place`, or of the item itself when the
    /// key is not named or not written there.
    pub fn locate(&self, path: &Path, place: Place, key: Option<&str>) -> String {
        let item = self.item(place);
        // A database inherits what its server sets.
        let owner = match place {
            Place::Database(server, _) => self.item(Place::Server(server)),
            _ => None,
        };
        let key = key.and_then(|key| {
            let mut holders = item.into_iter().chain(owner);
            holders.find_map(|node| node.entry(key)).map(|(at, _)| at)
        });
        let at = key.or_else(|| item?.at);
        match at.filter(|at| *at != Location::UNKNOWN) {
            Some(at) => format!("{}:{}:{}", shown_path(path), at.line(), at.column()),
            None => shown_path(path),
        }
    }

    /// The keys written at `place`.
    pub fn keys(&self, place: Place) -> impl Iterator<Item = &str> {
        let entries = match self.item(place).map(|node| &node.body) {
            Some(Body::Map(entries)) => entries.as_slice(),
            _ => &[],
        };
        entries.iter().map(|(key, _)| key.value.0.as_str())
    }

    fn item(&self, place: Place) -> Option<&Node> {
        let list = |key, index| self.0.get(key)?.nth(index);
        match place {
            Place::Admin => self.0.get("admin"),
            Place::PermissionsStore => self.0.get("permissions_store"),
            Place::Server(index) => list("servers", index),
            Place::Database(server, index) => list("servers", server)?.get("databases")?.nth(index),
            Place::Permission(index) => list("permissions", index),
            Place::Grant(block, index) => list("permissions", block)?.get("grants")?.nth(index),
            Place::ServiceAccount(index) => list("service_accounts", index),
            Place::Sink(index) => self.0.get("logging")?.get("stream")?.nth(index),
            Place::ResultDigest => self.0.get("logging")?.get("result_digest"),
        }
    }
}

impl Node {
    fn entry(&self, key: &str) -> Option<(Location, &Node)> {
        let Body::Map(entries) = &self.body else {
            return None;
        };
        let found = entries.iter().find(|(name, _)| name.value.0 == key);
        found.map(|(name, value)| (name.referenced, value))
    }

    fn get(&self, key: &str) -> Option<&Node> {
        self.entry(key).map(|(_, value)| value)
    }

    fn nth(&self, index: usize) -> Option<&Node> {
        match &self.body {
            Body::List(items) => items.get(index),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let spanned = Spanned::<Body>::deserialize(de)?;
        Ok(Self {
            at: Some(spanned.referenced),
            body: spanned.value,
        })
    }
}

impl<'de> Deserialize<'de> for Body {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(BodyVisitor)
    }
}

struct BodyVisitor;

impl<'de> Visitor<'de> for BodyVisitor {
    type Value = Body;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any YAML node")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Body, A::Error> {
        let mut entries = Vec::new();
        while let Some(entry) = map.next_entry()? {
            entries.push(entry);
        }
        Ok(Body::Map(entries))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Body, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Body::List(items))
    }

    fn visit_str<E>(self, _: &str) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_bytes<E>(self, _: &[u8]) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_bool<E>(self, _: bool) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_i128<E>(self, _: i128) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_u128<E>(self, _: u128) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_unit<E>(self) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_none<E>(self) -> Result<Body, E> {
        Ok(Body::Leaf)
    }

    fn visit_some<D: Deserializer<'de>>(self, de: D) -> Result<Body, D::Error> {
        Body::deserialize(de)
    }
}

/// A mapping key as text. One that is no string (`1:`, `yes:`) is legal YAML
/// and reads as what it says.
#[derive(Debug)]
struct Key(String);

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_any(KeyVisitor)
    }
}

struct KeyVisitor;

impl Visitor<'_> for KeyVisitor {
    type Value = Key;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a scalar key")
    }

    fn visit_str<E>(self, key: &str) -> Result<Key, E> {
        Ok(Key(key.to_string()))
    }

    fn visit_bool<E>(self, key: bool) -> Result<Key, E> {
        Ok(Key(key.to_string()))
    }

    fn visit_i64<E>(self, key: i64) -> Result<Key, E> {
        Ok(Key(key.to_string()))
    }

    fn visit_u64<E>(self, key: u64) -> Result<Key, E> {
        Ok(Key(key.to_string()))
    }

    fn visit_f64<E>(self, key: f64) -> Result<Key, E> {
        Ok(Key(key.to_string()))
    }

    fn visit_unit<E>(self) -> Result<Key, E> {
        Ok(Key("null".to_string()))
    }
}
