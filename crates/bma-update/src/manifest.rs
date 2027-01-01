//! The two signed files of a channel, `keys.json` and `manifest.json`. A field this helper does not
//! know is passed over, so that a later release may add one.

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::version::Version;

/// `keys.json`, signed by the offline root: the key that signs manifests, for a time.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Keys {
    /// Goes up by one with every new file. One lower than the last seen is refused.
    pub serial: u64,
    /// The online key, an `ssh-ed25519` line.
    pub online_key: String,
    /// The online key signs nothing after this, epoch seconds.
    pub expires_at: u64,
}

/// `manifest.json`, signed by the online key: the newest release of one product on one channel.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Manifest {
    /// `helper` or `companion`.
    pub product: String,
    /// `stable` or `beta`.
    pub channel: String,
    /// The release.
    pub version: Version,
    /// When this file was signed, epoch seconds. It is signed again at least every 30 days, with or
    /// without a new release.
    pub signed_at: u64,
    /// A helper below this does no work until it is updated.
    pub min_supported: Version,
    /// How many of a hundred helpers take this release now.
    pub rollout_percent: u8,
    /// The program for each system, by target name.
    pub targets: BTreeMap<String, Target>,
}

/// One gzipped program.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Target {
    /// Where it is.
    pub url: String,
    /// The SHA-256 of the file at `url`, lowercase hex.
    pub sha256: String,
    /// Its length in bytes.
    pub size: u64,
}

impl Manifest {
    /// Whether this release has reached `helper` yet: a stable place from 0 to 99, by the hash of
    /// its id and the version, below the percentage. So a helper that was reached stays reached, and
    /// the first ones are others with every release. Without an id (nothing enrolled) it is the last.
    #[must_use]
    pub fn reached(&self, helper: Option<&str>) -> bool {
        use sha2::{Digest, Sha256};
        let place = helper.map_or(99, |helper| {
            let hash = Sha256::digest(format!("{helper} {}", self.version));
            u32::from_be_bytes([hash[0], hash[1], hash[2], hash[3]]) % 100
        });
        place < u32::from(self.rollout_percent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rollout_percent: u8, version: &str) -> Manifest {
        Manifest {
            product: "helper".to_owned(),
            channel: "stable".to_owned(),
            version: version.parse().unwrap(),
            signed_at: 0,
            min_supported: "0.0.0".parse().unwrap(),
            rollout_percent,
            targets: BTreeMap::new(),
        }
    }

    fn who(manifest: &Manifest) -> Vec<bool> {
        (0..1000)
            .map(|n| manifest.reached(Some(&format!("hlp_{n}"))))
            .collect()
    }

    #[test]
    fn a_staged_release_reaches_its_share_and_only_grows() {
        let (tenth, half) = (who(&at(10, "1.2.3")), who(&at(50, "1.2.3")));
        let count = |who: &[bool]| who.iter().filter(|reached| **reached).count();
        assert!((60..140).contains(&count(&tenth)), "{}", count(&tenth));
        assert!((430..570).contains(&count(&half)), "{}", count(&half));
        assert!(
            tenth
                .iter()
                .zip(&half)
                .all(|(before, after)| !before || *after)
        );
        assert_eq!(count(&who(&at(0, "1.2.3"))), 0);
        assert_eq!(count(&who(&at(100, "1.2.3"))), 1000);
        assert_ne!(
            tenth,
            who(&at(10, "1.2.4")),
            "others go first the next time"
        );
    }

    #[test]
    fn a_helper_with_nothing_enrolled_is_the_last() {
        assert!(!at(99, "1.2.3").reached(None));
        assert!(at(100, "1.2.3").reached(None));
    }
}
