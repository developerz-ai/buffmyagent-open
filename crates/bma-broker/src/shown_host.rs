//! A host as a setup page shows it to a person (plan 104 slice 27, point 10). The page asks
//! "this key will be sent to `<host>`": what is shown must be exactly what the binding will
//! match, and must not be built to look like another name.
//!
//! [`check_shown_host`] is the binding's own parser ([`HostPattern::parse`]) with two more rules:
//!
//! - the text shown is already the normalized pattern, byte for byte. An upper-case letter, a
//!   trailing dot or a Unicode spelling would normalize to something else than the person read,
//!   so it is refused; an internationalized name is shown in its `xn--` form;
//! - no label mixes scripts. An `xn--` label is decoded and its letters must belong to one
//!   script, apart from the combinations East Asian names really use (Han with Hiragana and
//!   Katakana, with Bopomofo, or with Hangul, each also with Latin).
//!
//! A name wholly in one script that resembles a Latin name is not caught here: the page shows
//! such a name in its `xn--` form and in large text, and a preset's host is compared exactly.

use bma_types::Code;
use icu_properties::CodePointMapData;
use icu_properties::props::Script;

use crate::binding::HostPattern;

/// The scripts of `label`'s letters, without `Common` and `Inherited`.
fn scripts(label: &str) -> Vec<Script> {
    let map = CodePointMapData::<Script>::new();
    let mut found = Vec::new();
    for script in label.chars().map(|c| map.get(c)) {
        if script != Script::Common && script != Script::Inherited && !found.contains(&script) {
            found.push(script);
        }
    }
    found
}

/// Whether one label may hold these scripts together.
fn may_mix(found: &[Script]) -> bool {
    let within = |allowed: &[Script]| found.iter().all(|script| allowed.contains(script));
    found.len() <= 1
        || within(&[
            Script::Latin,
            Script::Han,
            Script::Hiragana,
            Script::Katakana,
        ])
        || within(&[Script::Latin, Script::Han, Script::Bopomofo])
        || within(&[Script::Latin, Script::Han, Script::Hangul])
}

/// Checks a host pattern as shown and answers it unchanged: the pattern the binding will hold.
///
/// # Errors
///
/// `X_HOST_URL_INVALID` for text that is not a pattern, that is not its own normalized form, or
/// that has a label of mixed scripts.
pub fn check_shown_host(shown: &str) -> Result<String, Code> {
    let canonical = match HostPattern::parse(shown)? {
        HostPattern::Exact(name) | HostPattern::Wildcard(name) => name,
        HostPattern::Ip(ip) => ip.to_string(),
    };
    let bare = shown.strip_prefix('[').and_then(|t| t.strip_suffix(']'));
    if canonical != bare.unwrap_or(shown) {
        return Err(Code::HostUrlInvalid);
    }
    for label in canonical
        .split('.')
        .filter(|label| label.starts_with("xn--"))
    {
        let (decoded, result) = idna::domain_to_unicode(label);
        if result.is_err() || !may_mix(&scripts(&decoded)) {
            return Err(Code::HostUrlInvalid);
        }
    }
    Ok(shown.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_name_and_a_wildcard_pass_unchanged() {
        for host in ["api.example.com", "*.example.com", "xn--mnchen-3ya.example"] {
            assert_eq!(check_shown_host(host).as_deref(), Ok(host), "{host}");
        }
    }

    #[test]
    fn a_name_that_normalizes_to_another_is_refused() {
        for host in [
            "API.example.com",
            "api.example.com.",
            "api.exam\u{3002}ple.com",
            "",
        ] {
            assert_eq!(check_shown_host(host), Err(Code::HostUrlInvalid), "{host}");
        }
    }

    #[test]
    fn a_label_of_mixed_scripts_is_refused() {
        // Latin letters with one Cyrillic letter in the middle, as an A-label.
        let (mixed, result) = idna::domain_to_ascii("ex\u{0430}mple.com")
            .map_or_else(|_| (String::new(), false), |name| (name, true));
        assert!(result && mixed.starts_with("xn--"), "{mixed}");
        assert_eq!(check_shown_host(&mixed), Err(Code::HostUrlInvalid));
    }
}
