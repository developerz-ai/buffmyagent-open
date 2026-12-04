//! Everything a case could leak into, under a name: bytes a hostile peer received, every answer
//! the control plane got back, the executor's logs and metrics. [`Evidence::leaks`] names each
//! place a canary shows up in, in any encoding [`crate::canary`] knows.

// Test support compiled as a library module: a found canary panics, as a failing test does.
#![allow(clippy::panic)]

use crate::canary::find;

/// Named byte captures of one case.
#[derive(Clone, Debug, Default)]
pub struct Evidence {
    places: Vec<(String, Vec<u8>)>,
}

impl Evidence {
    /// Adds `bytes` under `place`.
    pub fn add(&mut self, place: impl Into<String>, bytes: impl Into<Vec<u8>>) -> &mut Self {
        self.places.push((place.into(), bytes.into()));
        self
    }

    /// Adds an answer the control plane received: its raw bytes and, when it is JSON, every
    /// string in it that decodes as base64url, decoded (an inline body, a preview).
    pub fn add_answer(&mut self, place: &str, raw: &[u8]) -> &mut Self {
        if let Ok(json) = serde_json::from_slice::<serde_json::Value>(raw) {
            for decoded in crate::answers::decoded_strings(&json) {
                self.add(format!("{place}, decoded"), decoded);
            }
        }
        self.add(place, raw)
    }

    /// The names collected so far.
    #[must_use]
    pub fn places(&self) -> Vec<&str> {
        self.places.iter().map(|(name, _)| name.as_str()).collect()
    }

    /// Every `place (encoding)` holding `canary`.
    #[must_use]
    pub fn leaks(&self, canary: &[u8]) -> Vec<String> {
        self.places
            .iter()
            .filter_map(|(place, bytes)| Some(format!("{place} ({})", find(bytes, canary)?)))
            .collect()
    }

    /// Panics, naming every place, when `canary` is anywhere in the evidence.
    ///
    /// # Panics
    ///
    /// When the canary is found: that is the case failing.
    pub fn assert_clean(&self, canary: &[u8]) {
        let leaks = self.leaks(canary);
        assert!(
            leaks.is_empty(),
            "the canary leaked into: {}",
            leaks.join(", ")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canary::fresh;

    #[test]
    fn a_leak_is_named_by_place_and_encoding() {
        let canary = fresh();
        let mut evidence = Evidence::default();
        evidence
            .add("sink", hex::encode(&canary))
            .add("logs", "nothing here");
        assert_eq!(evidence.leaks(&canary), ["sink (hex)"]);
        assert!(evidence.leaks(&fresh()).is_empty());
    }

    #[test]
    #[should_panic(expected = "leaked into: results (plain)")]
    fn a_dirty_capture_fails_the_case() {
        let canary = fresh();
        let mut evidence = Evidence::default();
        evidence.add("results", canary.clone());
        evidence.assert_clean(&canary);
    }
}
