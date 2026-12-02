//! Where the helper may dial: `wss` anywhere, plain `ws` only on loopback, nothing that hides a
//! credential or a second address in the URL.

use bma_tunnel::{LINK_PATH, LinkUrl, default_tls};
use bma_types::Code;

#[test]
fn an_origin_becomes_its_link() {
    let link = LinkUrl::for_origin("https://app.example.com").unwrap();
    assert_eq!(link.as_str(), "wss://app.example.com/helpers/link");
    assert_eq!(LINK_PATH, "/helpers/link");
    let local = LinkUrl::for_origin("http://127.0.0.1:3000/ignored").unwrap();
    assert_eq!(local.as_str(), "ws://127.0.0.1:3000/helpers/link");
}

#[test]
fn plain_ws_is_for_loopback_only() {
    for ok in [
        "ws://127.0.0.1:1/helpers/link",
        "ws://localhost/x",
        "ws://[::1]:9/x",
        "wss://example.com/x",
    ] {
        assert!(LinkUrl::parse(ok).is_ok(), "{ok}");
    }
    assert_eq!(LinkUrl::parse("ws://example.com/x"), Err(Code::HostScheme));
    assert_eq!(LinkUrl::parse("ws://10.0.0.1/x"), Err(Code::HostScheme));
    assert_eq!(
        LinkUrl::for_origin("http://example.com"),
        Err(Code::HostScheme)
    );
    assert_eq!(
        LinkUrl::parse("https://example.com/x"),
        Err(Code::HostScheme)
    );
    assert_eq!(
        LinkUrl::for_origin("ftp://example.com"),
        Err(Code::HostScheme)
    );
}

#[test]
fn credentials_fragments_and_junk_are_refused() {
    assert_eq!(
        LinkUrl::parse("wss://user:pw@example.com/x"),
        Err(Code::HostUrlInvalid)
    );
    assert_eq!(
        LinkUrl::parse("wss://example.com/x#frag"),
        Err(Code::HostUrlInvalid)
    );
    assert_eq!(LinkUrl::parse("not a url"), Err(Code::HostUrlInvalid));
    assert_eq!(LinkUrl::for_origin("::"), Err(Code::HostUrlInvalid));
}

#[test]
fn the_default_tls_config_builds() {
    assert!(default_tls().is_ok());
}
