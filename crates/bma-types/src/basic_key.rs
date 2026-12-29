use serde::Deserialize;

/// Which half of a `user:password` pair is the key, where the password alone is not. Some servers
/// take the token as the user name, beside a fixed word or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BasicKey {
    /// The user name. The password is a word anyone may know, or empty.
    Username,
    /// Each half is one.
    Both,
}

impl BasicKey {
    /// The shortest half that can be a key: a shorter one cannot be told apart in a response.
    pub const MIN_LEN: usize = 4;

    /// As a sealed item spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Username => "username",
            Self::Both => "both",
        }
    }

    /// The most bytes of a user name.
    pub const MAX_USERNAME: usize = 256;

    /// The halves of `pair` that are keys, parted at the first colon as a server does it. `None`
    /// when there is no colon, when such a half is shorter than [`Self::MIN_LEN`], when the user name
    /// is longer than [`Self::MAX_USERNAME`], or for a control character in either half (RFC 7617).
    #[must_use]
    pub fn halves(self, pair: &[u8]) -> Option<Vec<&[u8]>> {
        let colon = pair.iter().position(|byte| *byte == b':')?;
        let (username, password) = (&pair[..colon], &pair[colon + 1..]);
        if username.len() > Self::MAX_USERNAME || pair.iter().any(u8::is_ascii_control) {
            return None;
        }
        let keys = match self {
            Self::Username => vec![username],
            Self::Both => vec![username, password],
        };
        keys.iter()
            .all(|key| key.len() >= Self::MIN_LEN)
            .then_some(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::BasicKey;

    #[test]
    fn a_pair_is_parted_at_its_first_colon_and_a_short_key_is_none() {
        let halves = |key: BasicKey, pair: &'static str| {
            key.halves(pair.as_bytes()).map(|found| {
                let text = |half: &[u8]| String::from_utf8_lossy(half).into_owned();
                found.into_iter().map(text).collect::<Vec<_>>()
            })
        };
        let (username, both) = (BasicKey::Username, BasicKey::Both);
        assert_eq!(halves(username, "token:"), Some(vec!["token".into()]));
        assert_eq!(halves(username, "token:x:y"), Some(vec!["token".into()]));
        assert_eq!(
            halves(both, "token:pass:word"),
            Some(vec!["token".into(), "pass:word".into()])
        );
        for (key, pair) in [
            (username, "no-colon"),
            (username, "abc:password"),
            (username, ":password"),
            (both, "token:"),
            (both, "token:abc"),
            (username, "tok\nen:"),
            (both, "token\0:password"),
            (username, "token:x\n"),
            (both, "token:pass\tword"),
        ] {
            assert_eq!(halves(key, pair), None, "{pair}");
        }
        let longest = "k".repeat(BasicKey::MAX_USERNAME);
        assert!(username.halves(format!("{longest}:").as_bytes()).is_some());
        assert!(username.halves(format!("{longest}k:").as_bytes()).is_none());
    }
}
