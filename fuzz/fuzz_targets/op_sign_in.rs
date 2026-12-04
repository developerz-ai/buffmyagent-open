//! Bytes as a 1Password service account token, through `op::sign_in_host` (104/08).
//!
//! Input: the first byte picks the form: the bytes as the token, or `ops_` and the rest in
//! base64url (so the JSON parser is reached). Asserts: no panic; a host that matches a region
//! is exactly that region's host, parses as a `BoundUrl` to itself and is admitted by the
//! adapter's binding (`*.1password.com`, `.ca`, `.eu`).

#![no_main]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bma_broker::{Binding, BoundUrl, Host, HostPattern, SecretBytes};
use bma_resolve::OpRegion;
use bma_resolve::op::sign_in_host;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&form, rest)) = data.split_first() else {
        return;
    };
    let token = if form % 2 == 0 {
        rest.to_vec()
    } else {
        format!("ops_{}", URL_SAFE_NO_PAD.encode(rest)).into_bytes()
    };
    let Ok(host) = sign_in_host(&SecretBytes::new(token)) else {
        return;
    };
    let Some(region) = [OpRegion::Com, OpRegion::Ca, OpRegion::Eu]
        .into_iter()
        .find(|r| r.host() == host)
    else {
        return;
    };
    let url = BoundUrl::parse(&format!("https://{host}/")).expect("a region host parses");
    assert_eq!(url.host(), &Host::Name(region.host().to_owned()));
    let patterns = ["*.1password.com", "*.1password.ca", "*.1password.eu"]
        .map(|p| HostPattern::parse(p).expect("pattern"));
    assert!(Binding::new(patterns.to_vec(), vec![443], false).admits(&url));
});
