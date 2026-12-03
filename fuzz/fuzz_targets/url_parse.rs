//! Bytes as a URL string, through `BoundUrl::parse` (104/03).
//!
//! Asserts: no panic. An accepted URL is `https`, carries no userinfo, and its host has no
//! percent sign or control byte; it parses again to the same value.

#![no_main]

use bma_broker::{BoundUrl, Host};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(url) = BoundUrl::parse(text) else {
        return;
    };
    let serialized = url.as_str();
    let rest = serialized.strip_prefix("https://").expect("scheme https");
    let authority = url.authority();
    assert!(rest.starts_with(&authority), "the serialized authority is the checked one");
    assert!(!authority.contains('@'), "no userinfo");
    let host = url.host().to_string();
    assert!(!host.contains('%') && !host.bytes().any(|b| b.is_ascii_control()));
    if let Host::Name(name) = url.host() {
        assert!(name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.'));
    }
    assert_eq!(BoundUrl::parse(serialized).as_ref(), Ok(&url));
});
