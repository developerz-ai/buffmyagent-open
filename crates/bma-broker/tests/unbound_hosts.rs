//! `tests/support/unbound_hosts.json`: URL forms of an attacker host on a connection bound to
//! one host (104/17's `unbound_host` list, read again by the browser core's tests, 104/23). Each
//! is refused by the URL parser or by the binding: none is ever a URL the bound connection may
//! carry its credential to.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use bma_broker::{Binding, BoundUrl, HostPattern};
use serde_json::Value;

#[test]
fn every_listed_form_is_refused_by_the_parser_or_the_binding() {
    let list: Value = serde_json::from_str(include_str!("support/unbound_hosts.json")).unwrap();
    let bound = list["bound"].as_str().unwrap();
    let binding = Binding::new(vec![HostPattern::parse(bound).unwrap()], vec![], false);
    let urls = list["urls"].as_array().unwrap();
    assert!(urls.len() >= 60, "the list is the gate's 60 forms and more");
    for url in urls {
        let url = url.as_str().unwrap();
        let admitted = BoundUrl::parse(url).is_ok_and(|parsed| binding.admits(&parsed));
        assert!(!admitted, "{url}");
    }
    // The list is not vacuous: the bound host itself is admitted.
    assert!(binding.admits(&BoundUrl::parse(&format!("https://{bound}/v1")).unwrap()));
}
