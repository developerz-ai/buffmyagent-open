//! A base URL and a `Location` value (104/04, step 7): `next_hop`, then the binding check the
//! fetch loop runs on the new URL.
//!
//! Asserts: no panic. A hop the binding accepts is an `https` URL whose host is the base's host
//! or exactly one label under `example.com`, on port 443, checked here by hand rather than by
//! `Binding`; it parses again to the same value.

#![no_main]

use bma_broker::{Binding, BoundUrl, Host, HostPattern, Next, next_hop};
use bytes::Bytes;
use http::Method;
use libfuzzer_sys::fuzz_target;

const STATUSES: [u16; 6] = [301, 302, 303, 307, 308, 200];

fuzz_target!(|data: &[u8]| {
    let Some((&status, rest)) = data.split_first() else {
        return;
    };
    let Ok(text) = std::str::from_utf8(rest) else {
        return;
    };
    let (base, location) = text
        .split_once('\n')
        .unwrap_or(("https://api.example.com/v1/", text));
    let Ok(base) = BoundUrl::parse(base) else {
        return;
    };
    let mut hosts = vec![HostPattern::parse("*.example.com").expect("pattern")];
    if let Ok(own) = HostPattern::parse(&base.host().to_string()) {
        hosts.push(own);
    }
    let binding = Binding::new(hosts, vec![], false);
    let status = STATUSES[usize::from(status) % STATUSES.len()];
    let hop = next_hop(
        status,
        Some(location),
        &base,
        &Method::GET,
        &Bytes::new(),
        false,
    );
    let Ok(Next::Follow { url, .. }) = hop else {
        return;
    };
    if binding.check(&url).is_err() {
        return;
    }
    assert!(url.as_str().starts_with("https://"));
    assert_eq!(url.port(), 443);
    let by_hand = match url.host() {
        Host::Name(name) => {
            name.split_once('.')
                .is_some_and(|(first, parent)| !first.is_empty() && parent == "example.com")
                || *url.host() == *base.host()
        }
        Host::Ip(_) => url.host() == base.host(),
    };
    assert!(by_hand, "an admitted hop outside the binding");
    assert_eq!(BoundUrl::parse(url.as_str()).as_ref(), Ok(&url));
});
