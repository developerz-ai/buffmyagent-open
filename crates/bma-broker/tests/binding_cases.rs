//! `Binding::admits` and `HostPattern::parse`: exact hosts, one-label wildcards, ports.

// Helpers outside a `#[test]` function panic on a broken fixture, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::{Binding, BoundUrl, HostPattern};
use bma_types::Code;

fn binding(hosts: &[&str]) -> Binding {
    let hosts = hosts
        .iter()
        .map(|host| HostPattern::parse(host).unwrap())
        .collect();
    Binding::new(hosts, vec![], false)
}

fn admitted(binding: &Binding, input: &str) -> bool {
    BoundUrl::parse(input).is_ok_and(|url| binding.admits(&url))
}

#[test]
fn a_host_that_only_ends_with_the_bound_host_is_refused() {
    let bound = binding(&["api.example.com"]);
    assert!(!admitted(&bound, "https://api.example.com.evil.net/"));
    assert!(!admitted(&bound, "https://xapi.example.com/"));
    assert!(!admitted(&bound, "https://evilapi.example.com/"));
    assert!(!admitted(&bound, "https://example.com/"));
    assert!(admitted(&bound, "https://api.example.com/"));
    assert!(admitted(&bound, "https://API.example.com./v1"));
}

#[test]
fn userinfo_fragment_and_backslash_tricks_never_reach_the_bound_host() {
    let bound = binding(&["api.example.com"]);
    for input in [
        "https://api.example.com@evil.net/",
        "https://evil.net#@api.example.com/",
        "https://evil.net\\@api.example.com/",
        "https://evil.net?@api.example.com/",
        "https://evil.net/@api.example.com/",
        "https://api.example.com:8443/",
    ] {
        assert!(!admitted(&bound, input), "{input}");
    }
}

#[test]
fn a_wildcard_admits_exactly_one_extra_label() {
    let bound = binding(&["*.example.com"]);
    assert!(admitted(&bound, "https://a.example.com/"));
    assert!(!admitted(&bound, "https://example.com/"));
    assert!(!admitted(&bound, "https://a.b.example.com/"));
    assert!(!admitted(&bound, "https://a.example.com.evil.net/"));
}

#[test]
fn ports_are_listed_or_443() {
    let hosts = vec![HostPattern::parse("api.example.com").unwrap()];
    let custom = Binding::new(hosts, vec![8443], false);
    assert!(admitted(&custom, "https://api.example.com:8443/"));
    assert!(!admitted(&custom, "https://api.example.com/"));
    assert!(
        !Binding::new(vec![], vec![], false)
            .admits(&BoundUrl::parse("https://a.example.com/").unwrap())
    );
}

#[test]
fn bad_patterns_are_refused_at_creation() {
    for pattern in [
        "*",
        "*.",
        "*.com",
        "*.co.uk",
        "*.github.io",
        "a.*.example.com",
        "*a.example.com",
        "api*.example.com",
        "*.*.example.com",
        "",
        "a..b",
        "exa mple.com",
        "аpi.example.com",
        "https://api.example.com",
        "api.example.com/path",
        "api.example.com:443",
        "127.1",
        "0x7f.1",
        "2130706433",
        "a.example.123",
        "*.0x7f",
    ] {
        assert_eq!(
            HostPattern::parse(pattern),
            Err(Code::HostUrlInvalid),
            "{pattern:?}"
        );
    }
}

#[test]
fn patterns_are_normalized_like_hosts() {
    assert_eq!(
        HostPattern::parse("API.Example.com.").unwrap(),
        HostPattern::Exact("api.example.com".into())
    );
    assert_eq!(
        HostPattern::parse("*.Example.com").unwrap(),
        HostPattern::Wildcard("*.example.com".into())
    );
    assert_eq!(
        HostPattern::parse("[::1]").unwrap(),
        HostPattern::Ip("::1".parse().unwrap())
    );
}

#[test]
fn the_sealed_form_deserializes_and_a_bad_pattern_refuses_it_whole() {
    let bound: Binding =
        serde_json::from_str(r#"{"hosts":["api.example.com"],"ports":[443,8443]}"#).unwrap();
    assert!(admitted(&bound, "https://api.example.com:8443/"));
    assert!(!bound.allow_private());
    assert!(serde_json::from_str::<Binding>(r#"{"hosts":["api.example.com","*.com"]}"#).is_err());
    assert!(serde_json::from_str::<Binding>(r#"{"hosts":[],"extra":1}"#).is_err());
}
