//! Properties of `BoundUrl::parse` and `Binding::admits` (104/18).
//!
//! `admits` is checked against `reference_admits`, written from the rule table of slice 03
//! (step 4: an exact pattern matches that host only, `*.<parent>` exactly one extra left-most
//! label; step 5: the port is listed, or 443 when none is), not from `binding.rs`.

#![allow(clippy::unwrap_used)]

use std::net::IpAddr;

use bma_broker::{Binding, BoundUrl, Host, HostPattern};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

/// Slice 03, steps 4 and 5, over an already normalized host. 15 lines.
fn reference_admits(patterns: &[String], ports: &[u16], host: &Host, port: u16) -> bool {
    let ports_ok = if ports.is_empty() {
        port == 443
    } else {
        ports.contains(&port)
    };
    let host_ok = patterns.iter().any(|pattern| match host {
        Host::Ip(ip) => pattern.trim_matches(['[', ']']).parse::<IpAddr>() == Ok(*ip),
        Host::Name(name) => match pattern.strip_prefix("*.") {
            Some(parent) => match name.split_once('.') {
                Some((first, rest)) => !first.is_empty() && rest == parent,
                None => false,
            },
            None => name == pattern,
        },
    });
    ports_ok && host_ok
}

const LABELS: &[&str] = &[
    "api", "a", "b", "x", "xapi", "example", "evil", "com", "net",
];

/// A label from the pool, in random case: hosts and patterns collide often.
fn label() -> impl Strategy<Value = String> {
    (prop::sample::select(LABELS), any::<u64>()).prop_map(|(label, bits)| {
        label
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if bits >> (i % 64) & 1 == 1 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect()
    })
}

/// 1 to 4 pool labels: a host's, before casing and the trailing dot.
fn labels() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(label(), 1..=4)
}

/// A pattern made from `labels`, so patterns and hosts meet often: one of its suffixes (exact
/// or under `*.`), that suffix with a letter in front, or a pool pattern.
fn pattern_near(labels: Vec<String>) -> impl Strategy<Value = String> {
    let lower: Vec<String> = labels.iter().map(|l| l.to_lowercase()).collect();
    let n = lower.len();
    (0..n, 0u8..4, pattern()).prop_map(move |(from, form, pool)| {
        let suffix = lower[from..].join(".");
        match form {
            0 => suffix,
            1 => format!("*.{suffix}"),
            2 => format!("x{suffix}"),
            _ => pool,
        }
    })
}

fn pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::collection::vec(label(), 1..=3).prop_map(|l| l.join(".").to_lowercase()),
        prop::collection::vec(label(), 2..=3)
            .prop_map(|l| format!("*.{}", l.join(".").to_lowercase())),
        Just("127.0.0.1".to_owned()),
        Just("[::1]".to_owned()),
    ]
}

/// The host as written in a URL: the labels with a trailing dot or not, or an IP literal form.
fn host_of(labels: Vec<String>) -> impl Strategy<Value = String> {
    let ip = prop::sample::select(vec![
        "127.0.0.1",
        "127.1",
        "0x7f.1",
        "2130706433",
        "[::1]",
        "[::ffff:127.0.0.1]",
    ]);
    (any::<bool>(), prop::option::weighted(0.1, ip)).prop_map(move |(dot, ip)| match ip {
        Some(ip) => ip.to_owned(),
        None => format!("{}{}", labels.join("."), if dot { "." } else { "" }),
    })
}

/// An `https` URL around `host`, with an optional port, path and query, and sometimes one of the
/// tricks of the red-team list in front of or after the host.
fn url_around(host: String) -> impl Strategy<Value = String> {
    let port = prop::sample::select(vec!["", ":443", ":8443", ":80"]);
    let trick = prop::sample::select(vec!["", "", "", "user@", "api.example.com@", "a:b@"]);
    let tail = prop::sample::select(vec![
        "/",
        "/v1/items",
        "/v1?q=1",
        "#@api.example.com/",
        "?@api.example.com",
        "/@api.example.com/",
    ]);
    (trick, port, tail).prop_map(move |(t, p, tail)| format!("https://{t}{host}{p}{tail}"))
}

fn url() -> impl Strategy<Value = String> {
    labels().prop_flat_map(host_of).prop_flat_map(url_around)
}

/// A URL and 1 to 3 patterns made near its host.
fn url_and_patterns() -> impl Strategy<Value = (String, Vec<String>)> {
    labels().prop_flat_map(|labels| {
        let patterns = prop::collection::vec(pattern_near(labels.clone()), 1..=3);
        (host_of(labels).prop_flat_map(url_around), patterns)
    })
}

proptest! {
    // Failing seeds are kept beside this file and replayed first (cargo runs a test in its
    // package's directory).
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct("tests/prop_url.proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_url_parse_never_panics(input in any::<String>()) {
        let _ = BoundUrl::parse(&input);
    }

    #[test]
    fn prop_url_parse_is_idempotent_and_one_host_is_used(input in prop_oneof![url(), any::<String>()]) {
        let Ok(url) = BoundUrl::parse(&input) else { return Ok(()) };
        let again = BoundUrl::parse(url.as_str()).unwrap();
        prop_assert_eq!(&again, &url);
        prop_assert_eq!(again.as_str(), url.as_str());
        // The URL made of the parts the dial and the request line read is the same URL. (An
        // IPv6 host may print in another form than the serialization: `::ffff:7f00:1`.)
        let rebuilt = format!("https://{}{}", url.authority(), url.path_and_query());
        let reparsed = BoundUrl::parse(&rebuilt);
        prop_assert_eq!(reparsed.as_ref(), Ok(&url));
        let authority = url.authority();
        let port_suffix = format!(":{}", url.port());
        let host_part = authority.strip_suffix(&port_suffix).unwrap_or(&authority);
        prop_assert_eq!(host_part, url.host().to_string());
        prop_assert!(url.port() != 443 || !authority.ends_with(":443"));
        if let Host::Name(name) = url.host() {
            // The TLS server name is built from this text: it must be a valid DNS name.
            prop_assert!(rustls::pki_types::ServerName::try_from(name.as_str()).is_ok(), "{name}");
            prop_assert!(!name.ends_with('.') && name.bytes().all(|b| !b.is_ascii_uppercase()));
        }
    }

    /// Lengths around the bound, in characters that may grow when they are escaped.
    #[test]
    fn prop_url_a_long_url_is_refused_or_parses_again(
        host in labels().prop_flat_map(host_of),
        grow in "[\"'<>]{0,64}",
        times in 0usize..200,
        fill in 0usize..8192,
        query in any::<bool>(),
    ) {
        let mark = if query { "?" } else { "" };
        let input = format!("https://{host}/{mark}{}{}", grow.repeat(times), "a".repeat(fill));
        let Ok(url) = BoundUrl::parse(&input) else { return Ok(()) };
        prop_assert!(url.as_str().len() <= bma_broker::MAX_URL_BYTES);
        let again = BoundUrl::parse(url.as_str());
        prop_assert_eq!(again.as_ref(), Ok(&url));
        let rebuilt = BoundUrl::parse(&format!("https://{}{}", url.authority(), url.path_and_query()));
        prop_assert_eq!(rebuilt.as_ref(), Ok(&url));
    }

    #[test]
    fn prop_url_admits_matches_the_reference(
        (input, patterns) in url_and_patterns(),
        ports in prop::sample::subsequence(vec![443u16, 8443, 80], 0..=2),
    ) {
        let Ok(url) = BoundUrl::parse(&input) else { return Ok(()) };
        // A pattern refused at creation (`*.example`, a public suffix) is left out of both.
        let (patterns, parsed): (Vec<String>, Vec<HostPattern>) = patterns
            .into_iter()
            .filter_map(|p| HostPattern::parse(&p).ok().map(|parsed| (p, parsed)))
            .unzip();
        let binding = Binding::new(parsed, ports.clone(), false);
        let expected = reference_admits(&patterns, &ports, url.host(), url.port());
        prop_assert_eq!(binding.admits(&url), expected, "{} against {:?} {:?}", url.as_str(), patterns, ports);
    }
}

/// The shrunk case that caught the seeded `ends_with` host match (104/18, "Tests to add"):
/// `https://xAPI/` against `api`, and a host one label under an exact pattern.
#[test]
fn prop_url_regression_ends_with_host_match() {
    for (input, pattern) in [
        ("https://xAPI/", "api"),
        ("https://a.api.example.com/", "api.example.com"),
        ("https://xapi.example.com/", "api.example.com"),
    ] {
        let patterns = vec![pattern.to_owned()];
        let binding = Binding::new(vec![HostPattern::parse(pattern).unwrap()], vec![], false);
        let url = BoundUrl::parse(input).unwrap();
        assert!(!reference_admits(&patterns, &[], url.host(), url.port()));
        assert!(!binding.admits(&url), "{input}");
    }
}

/// The `url_parse` fuzz target's find (corpus `ipv6-mapped-other-form`): an IPv4-mapped IPv6
/// host serializes as `[::ffff:7f00:1]` while `authority()` prints `[::ffff:127.0.0.1]`. Two
/// spellings of one address: the URL built from the authority is the same `BoundUrl`.
#[test]
fn prop_url_regression_mapped_ipv6_authority_is_the_same_host() {
    let url = BoundUrl::parse("https://[::ffff:7f00:1]/").unwrap();
    assert_eq!(url.as_str(), "https://[::ffff:7f00:1]/");
    assert_eq!(url.authority(), "[::ffff:127.0.0.1]");
    let rebuilt = format!("https://{}{}", url.authority(), url.path_and_query());
    assert_eq!(BoundUrl::parse(&rebuilt).unwrap(), url);
}

/// The `url_parse` fuzz target's find (corpus `escapes-past-the-longest-url`): 4025 bytes as
/// written, 12025 once each `'` of the query is `%27`. It was accepted and then refused when read
/// again. An accepted URL always parses again, so this one is refused.
#[test]
fn prop_url_regression_escapes_count_toward_the_longest_url() {
    let input = format!("https://api.example.com/?{}", "'".repeat(4000));
    assert_eq!(input.len(), 4025);
    assert_eq!(
        BoundUrl::parse(&input).unwrap_err(),
        bma_types::Code::HostUrlInvalid
    );
}
