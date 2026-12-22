//! What a config file gets wrong, each failure kept with the item it is
//! about, so the one boot abort lists them all and points at each line.

use std::path::Path;

use super::ConfigFileError;
use super::outline::Outline;

pub(super) use super::outline::Place;

#[derive(Debug, Default)]
pub(super) struct Faults {
    refused: Vec<Fault>,
    deprecated: Vec<Fault>,
}

#[derive(Debug)]
struct Fault {
    place: Place,
    key: Option<String>,
    error: ConfigFileError,
}

impl Faults {
    /// The value, or `None` with its failure recorded at `place`.
    pub fn keep<T>(&mut self, place: Place, result: Result<T, ConfigFileError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.add(place, error);
                None
            }
        }
    }

    pub fn add(&mut self, place: Place, error: ConfigFileError) {
        self.refused.push(Fault {
            place,
            key: None,
            error,
        });
    }

    /// A mistake at `key` that a released 2.x boots with. A minor must not
    /// turn a running deployment into a crash loop, so until 3.0 it is a
    /// warning at boot and an error only in `--check`. What it does at run
    /// time stays as it was.
    pub fn deprecate(&mut self, place: Place, key: &str, what: String) {
        self.deprecated.push(Fault {
            place,
            key: Some(key.to_string()),
            error: ConfigFileError::Deprecated(what),
        });
    }

    pub fn is_empty(&self) -> bool {
        self.refused.is_empty()
    }

    /// The deprecated ones when nothing is refused, [`Self::into_error`]
    /// otherwise.
    pub fn finish(
        self,
        file: Option<&Path>,
        outline: &Outline,
    ) -> Result<Vec<ConfigFileError>, ConfigFileError> {
        if !self.is_empty() {
            return Err(self.into_error(file, outline));
        }
        let deprecated = self.deprecated.into_iter();
        Ok(deprecated.map(|fault| fault.at(file, outline)).collect())
    }

    /// One error for all of them, the deprecated ones last, so a config is
    /// fixed in one pass. `file` is where the YAML came from; without one there
    /// is no line to point at.
    pub fn into_error(self, file: Option<&Path>, outline: &Outline) -> ConfigFileError {
        let all = self.refused.into_iter().chain(self.deprecated);
        ConfigFileError::from_errors(all.map(|fault| fault.at(file, outline)).collect())
    }
}

impl Fault {
    fn at(self, file: Option<&Path>, outline: &Outline) -> ConfigFileError {
        match file {
            Some(path) => {
                let mut position = outline.locate(path, self.place, self.key.as_deref());
                if let Some(entry) = self.place.entry() {
                    position.push_str(&format!(": {entry}"));
                }
                ConfigFileError::At {
                    position,
                    error: Box::new(self.error),
                }
            }
            None => self.error,
        }
    }
}
