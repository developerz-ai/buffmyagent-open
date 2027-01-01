//! What this build may be updated from: the root key, the product and the channel, all compiled in,
//! and where the channel's files are. No setting, file or message changes any of them.

use ed25519_dalek::VerifyingKey;

use crate::sshsig::public_key;

/// The one place the root key is named. Comment lines and, once there is a key, its line.
const ROOT: &str = include_str!("../../../release/keys/root.pub");

/// The channel this build belongs to: `stable` or `beta` in a release, `unsigned` in a build made
/// before there is a key, `source` when nobody said. Set by `BMA_RELEASE_CHANNEL` at build time.
pub const CHANNEL: &str = match option_env!("BMA_RELEASE_CHANNEL") {
    Some(channel) => channel,
    None => "source",
};

/// This program, as a manifest names it.
pub const PRODUCT: &str = "helper";

const DOWNLOADS: &str =
    "https://github.com/developerz-ai/buffmyagent-open/releases/download/helper-";

/// Where a release's files are answered from: GitHub, and the two hosts it sends a download on to.
const HOSTS: [&str; 3] = [
    "github.com",
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

// A release without a root key could never be updated, nor its successor trusted: it is not built.
const _: () = assert!(
    !signed_channel(CHANNEL) || names_a_key(ROOT),
    "a build for the stable or beta channel needs the root key in release/keys/root.pub"
);

/// Whether releases of `channel` are signed.
#[must_use]
pub const fn signed_channel(channel: &str) -> bool {
    same(channel.as_bytes(), b"stable") || same(channel.as_bytes(), b"beta")
}

const fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && starts(a, 0, b)
}

/// Whether `text` has `word` at `at`.
const fn starts(text: &[u8], at: usize, word: &[u8]) -> bool {
    let mut n = 0;
    while n < word.len() {
        if at + n >= text.len() || text[at + n] != word[n] {
            return false;
        }
        n += 1;
    }
    true
}

/// Whether a key file has a line that is a key and no comment.
const fn names_a_key(file: &str) -> bool {
    let text = file.as_bytes();
    let mut at = 0;
    while at < text.len() {
        if (at == 0 || text[at - 1] == b'\n') && starts(text, at, b"ssh-ed25519 ") {
            return true;
        }
        at += 1;
    }
    false
}

/// What releases are held against.
#[derive(Clone, Debug)]
pub struct Release {
    /// The offline root's public key. `None`: this build takes no release.
    pub root: Option<VerifyingKey>,
    /// The product a manifest must be for.
    pub product: String,
    /// The channel a manifest must be for.
    pub channel: String,
    /// The folder of the channel's files, `https://…` with no slash at the end.
    pub base: String,
    /// The hosts a release's files may come from.
    pub hosts: Vec<String>,
}

impl Release {
    /// What this build was compiled with.
    #[must_use]
    pub fn compiled() -> Self {
        Self {
            root: root_key(ROOT).filter(|_| signed_channel(CHANNEL)),
            product: PRODUCT.to_owned(),
            channel: CHANNEL.to_owned(),
            base: format!("{DOWNLOADS}{CHANNEL}"),
            hosts: HOSTS.map(str::to_owned).to_vec(),
        }
    }
}

/// The key of a key file.
fn root_key(file: &str) -> Option<VerifyingKey> {
    file.lines().find_map(public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_of_comments_names_no_key() {
        assert!(!names_a_key(
            "# ssh-ed25519 is the kind of key\n# none yet\n"
        ));
        assert!(names_a_key("# the key\nssh-ed25519 AAAA root\n"));
        assert!(names_a_key("ssh-ed25519 AAAA root"));
        assert!(root_key("# ssh-ed25519 AAAA root\n").is_none());
    }

    #[test]
    fn only_stable_and_beta_are_signed() {
        assert!(signed_channel("stable") && signed_channel("beta"));
        for other in ["source", "unsigned", "", "stabl", "stable2"] {
            assert!(!signed_channel(other), "{other}");
        }
    }

    /// Both readers of the key file agree on the one in the repository, so a line that only looks
    /// like a key does not pass for one.
    #[test]
    fn the_key_file_holds_a_key_or_none() {
        assert_eq!(names_a_key(ROOT), root_key(ROOT).is_some());
    }

    #[test]
    fn a_build_from_source_takes_no_release() {
        if !signed_channel(CHANNEL) {
            assert!(Release::compiled().root.is_none());
        }
    }
}
