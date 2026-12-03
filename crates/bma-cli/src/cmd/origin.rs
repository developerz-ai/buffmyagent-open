//! Whether a URL the app sends (`enroll`'s `verification_uri`) is on the configured origin:
//! `https`, the same host and the same port, both parsed by the repo's one URL parser
//! (`bma_broker::BoundUrl`). A URL anywhere else is never shown to the person.

use bma_broker::BoundUrl;

/// `uri` is an `https` URL on the scheme, host and port of `origin`.
#[must_use]
pub fn same_origin(origin: &str, uri: &str) -> bool {
    match (BoundUrl::parse(origin), BoundUrl::parse(uri)) {
        (Ok(origin), Ok(uri)) => origin.host() == uri.host() && origin.port() == uri.port(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::same_origin;

    #[test]
    fn only_https_on_the_configured_host_and_port_passes() {
        let origin = "https://app.example.com";
        assert!(same_origin(origin, "https://app.example.com/activate"));
        assert!(same_origin(
            origin,
            "https://APP.example.com:443/activate?x=1"
        ));
        assert!(same_origin(
            "https://app.example.com:8443",
            "https://app.example.com:8443/a"
        ));
        for uri in [
            "http://app.example.com/activate",
            "https://app.example.com.evil.example/activate",
            "https://evil.example/https://app.example.com",
            "https://app.example.com:444/activate",
            "https://user@app.example.com/activate",
            "javascript:alert(1)",
            "",
        ] {
            assert!(!same_origin(origin, uri), "{uri}");
        }
        assert!(!same_origin(
            "http://app.example.com",
            "http://app.example.com/a"
        ));
    }
}
