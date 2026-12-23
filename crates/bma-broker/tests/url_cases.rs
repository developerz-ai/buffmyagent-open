//! `BoundUrl::parse`: what it refuses, in order, and what it normalizes.

// Helpers outside a `#[test]` function panic on a broken fixture, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;

use bma_broker::{Binding, BoundUrl, Host, HostPattern, MAX_URL_BYTES};
use bma_types::Code;

fn refused(input: &str) -> Code {
    BoundUrl::parse(input).expect_err(input)
}

#[test]
fn bad_bytes_are_refused_before_anything_else() {
    let long = format!("https://api.example.com/{}", "a".repeat(8192));
    for input in [
        long.as_str(),
        "https://api.example.com/a b",
        "https://api.example.com/a\tb",
        "https://api.example.com/\u{7f}",
        "https://api.example.com\\@evil.net/",
        "https://аpi.example.com/",
        "https://api.example.com/caf\u{e9}",
        // Bad bytes win over a bad scheme: the order is fixed.
        "http://api.example.com/a b",
    ] {
        assert_eq!(refused(input), Code::HostUrlInvalid, "{input:?}");
    }
}

/// The bound is on what is sent, not only on what was read: the parser sends `"` as `%22`, a join
/// adds the base's path, and an IPv4-mapped host prints longer than it was written.
#[test]
fn a_url_that_is_too_long_once_escaped_is_refused() {
    let base = "https://api.example.com/?";
    let room = MAX_URL_BYTES - base.len();
    let longest = format!("{base}{}{}", "\"".repeat(room / 3), "a".repeat(room % 3));
    let url = BoundUrl::parse(&longest).unwrap();
    assert_eq!(url.as_str().len(), MAX_URL_BYTES);
    assert_eq!(BoundUrl::parse(url.as_str()).unwrap(), url);
    assert_eq!(refused(&format!("{longest}a")), Code::HostUrlInvalid);

    let folder =
        BoundUrl::parse(&format!("https://api.example.com/{}/", "a".repeat(8000))).unwrap();
    assert!(folder.join(&"b".repeat(100)).is_ok());
    assert_eq!(
        folder.join(&"b".repeat(200)).unwrap_err(),
        Code::HostUrlInvalid
    );

    let mapped = "https://[::ffff:7f00:1]/";
    let room = MAX_URL_BYTES - "https://[::ffff:127.0.0.1]/".len();
    let url = BoundUrl::parse(&format!("{mapped}{}", "a".repeat(room))).unwrap();
    let rebuilt = format!("https://{}{}", url.authority(), url.path_and_query());
    assert_eq!(BoundUrl::parse(&rebuilt).unwrap(), url);
    assert_eq!(
        refused(&format!("{mapped}{}", "a".repeat(room + 1))),
        Code::HostUrlInvalid
    );
}

#[test]
fn only_https_is_accepted() {
    for input in [
        "http://api.example.com/",
        "ftp://api.example.com/",
        "wss://api.example.com/",
        "file:///etc/passwd",
        "data:text/plain,x",
        "HTTP://api.example.com/",
    ] {
        assert_eq!(refused(input), Code::HostScheme, "{input}");
    }
}

#[test]
fn credentials_in_the_url_and_bad_hosts_are_refused() {
    for input in [
        "https://user@api.example.com/",
        "https://user:pass@api.example.com/",
        "https://:pass@api.example.com/",
        "https://a..example.com/",
        "https://example.com../",
        &format!("https://{}.example.com/", "a".repeat(64)),
        &format!("https://{}com/", "abcdefghi.".repeat(26)),
        "https://exa_mple.com/",
        "https://-example.com/",
        "not a url",
        "https://",
    ] {
        assert_eq!(refused(input), Code::HostUrlInvalid, "{input}");
    }
}

#[test]
fn a_percent_escape_in_a_host_is_decoded_once_by_the_parser_and_never_again() {
    let url = BoundUrl::parse("https://exa%6dple.com/").unwrap();
    assert_eq!(url.host(), &Host::Name("example.com".into()));
    assert_eq!(url.as_str(), "https://example.com/");
    assert_eq!(
        BoundUrl::parse("https://exa%25mple.com/").unwrap_err(),
        Code::HostUrlInvalid
    );
}

#[test]
fn hosts_are_normalized_and_the_port_is_explicit() {
    let url = BoundUrl::parse("https://API.Example.COM./v1/Items?b=2&a=1#frag").unwrap();
    assert_eq!(url.host(), &Host::Name("api.example.com".into()));
    assert_eq!(url.port(), 443);
    assert_eq!(url.path_and_query(), "/v1/Items?b=2&a=1");
    assert_eq!(url.as_str(), "https://api.example.com/v1/Items?b=2&a=1");
    assert_eq!(url.authority(), "api.example.com");

    let other = BoundUrl::parse("https://api.example.com:8443/").unwrap();
    assert_eq!(other.port(), 8443);
    assert_eq!(other.authority(), "api.example.com:8443");
    assert_eq!(
        BoundUrl::parse("https://api.example.com:443/")
            .unwrap()
            .port(),
        443
    );
}

#[test]
fn every_ip_literal_form_parses_as_an_ip_and_needs_an_exact_literal_binding() {
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
    for (input, ip) in [
        ("https://0x7f.1/", loopback),
        ("https://2130706433/", loopback),
        ("https://0177.0.0.1/", loopback),
        ("https://127.1/", loopback),
        ("https://[::ffff:127.0.0.1]/", mapped),
    ] {
        let url = BoundUrl::parse(input).unwrap();
        assert_eq!(url.host(), &Host::Ip(ip), "{input}");
        let by_name = Binding::new(vec![HostPattern::parse("localhost").unwrap()], vec![], true);
        assert_eq!(by_name.check(&url), Err(Code::HostNotBound), "{input}");
        let exact = Binding::new(vec![HostPattern::Ip(ip)], vec![], true);
        assert!(exact.admits(&url), "{input}");
    }
    // An IPv4 binding does not admit the IPv4-mapped IPv6 spelling of the same address.
    let v4 = Binding::new(vec![HostPattern::parse("127.0.0.1").unwrap()], vec![], true);
    assert!(!v4.admits(&BoundUrl::parse("https://[::ffff:127.0.0.1]/").unwrap()));
}

#[test]
fn a_raw_unicode_host_is_refused_and_its_a_label_is_another_host() {
    assert_eq!(refused("https://аpi.example.com/"), Code::HostUrlInvalid);
    let a_label = BoundUrl::parse("https://xn--pi-7cd.example.com/").unwrap();
    assert_eq!(a_label.host(), &Host::Name("xn--pi-7cd.example.com".into()));
    let binding = Binding::new(
        vec![HostPattern::parse("api.example.com").unwrap()],
        vec![],
        false,
    );
    assert_eq!(binding.check(&a_label), Err(Code::HostNotBound));
}

#[test]
fn a_redirect_target_is_joined_and_parsed_with_the_same_rules() {
    let base = BoundUrl::parse("https://api.example.com/v1/items?page=2").unwrap();
    assert_eq!(
        base.join("next").unwrap().as_str(),
        "https://api.example.com/v1/next"
    );
    assert_eq!(
        base.join("//other.example.com/x").unwrap().host(),
        &Host::Name("other.example.com".into())
    );
    assert_eq!(
        base.join("http://api.example.com/").unwrap_err(),
        Code::HostScheme
    );
    assert_eq!(base.join("/a b").unwrap_err(), Code::HostUrlInvalid);
    assert_eq!(
        base.join("https://u:p@api.example.com/").unwrap_err(),
        Code::HostUrlInvalid
    );
}

/// The bytes handed to the dialer and the request line come from `BoundUrl` accessors only:
/// what the checker saw is what is sent.
#[test]
fn the_request_line_is_what_the_checker_saw() {
    let url = BoundUrl::parse("https://api.example.com/v1/%7Ex/../y?q=%20").unwrap();
    assert_eq!(url.path_and_query(), "/v1/y?q=%20");
    assert!(url.as_str().ends_with(&url.path_and_query()));
}
