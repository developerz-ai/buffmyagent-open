//! Name rules that every build shares, the browser's included: which DNS names are internal, and
//! what login text may hold. The proxy screen (104/20) and the extension's target check (104/23)
//! read the same list, so the two cannot disagree about what is private.

/// The longest username or password a SOCKS5 handshake can carry, and the cap for both kinds.
pub const MAX_LOGIN_BYTES: usize = 255;

/// Names a resolver outside the executor would resolve inside its own network.
const INTERNAL_SUFFIXES: [&str; 5] = [
    ".localhost",
    ".local",
    ".internal",
    ".svc",
    ".cluster.local",
];

/// Cloud instance metadata names that do not end in one of [`INTERNAL_SUFFIXES`].
const METADATA_NAMES: [&str; 5] = [
    "localhost",
    "metadata",
    "metadata.goog",
    "instance-data",
    "metadata.tencentyun.com",
];

/// True for a name the executor refuses to hand a resolver it cannot screen (a proxy's, the
/// browser's): `localhost` and the internal suffixes, a metadata name, and a single label, which
/// that resolver would complete with its own search domains.
#[must_use]
pub fn is_internal_name(name: &str) -> bool {
    !name.contains('.')
        || METADATA_NAMES.contains(&name)
        || INTERNAL_SUFFIXES
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

/// Login text: 1 to [`MAX_LOGIN_BYTES`] bytes, no `:` and no control character.
#[must_use]
pub fn is_login_text(text: &str) -> bool {
    (1..=MAX_LOGIN_BYTES).contains(&text.len()) && is_plain(text)
}

/// No `:` and no control character: the text can never end a username early or start a line.
pub(crate) fn is_plain(text: &str) -> bool {
    !text.chars().any(|c| c == ':' || c.is_control())
}

#[cfg(test)]
mod tests {
    use super::is_internal_name;

    #[test]
    fn internal_names_are_known_by_suffix_and_by_name() {
        for name in [
            "localhost",
            "db.localhost",
            "printer.local",
            "metadata.google.internal",
            "api.default.svc",
            "api.default.svc.cluster.local",
            "metadata",
            "metadata.goog",
            "intranet",
        ] {
            assert!(is_internal_name(name), "{name}");
        }
        for name in [
            "api.example.com",
            "localhost.example.com",
            "svc.example.com",
        ] {
            assert!(!is_internal_name(name), "{name}");
        }
    }
}
