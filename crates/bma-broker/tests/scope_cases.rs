//! `Scope::check`: the connection's method and path rules, which only narrow.

// Helpers outside a `#[test]` function panic on a broken fixture, like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bma_broker::{BoundUrl, Mode, Scope, method};
use bma_types::Code;
use http::Method;

fn url(input: &str) -> BoundUrl {
    BoundUrl::parse(input).unwrap()
}

fn prefixed(prefixes: &[&str]) -> Scope {
    Scope {
        path_prefixes: prefixes.iter().map(|p| (*p).to_owned()).collect(),
        ..Scope::default()
    }
}

#[test]
fn dot_segments_and_encoded_slashes_never_escape_a_prefix() {
    let scope = prefixed(&["/v1"]);
    for input in [
        "https://api.example.com/v1/%2e%2e/admin",
        "https://api.example.com/v1/..%2fadmin",
        "https://api.example.com/v1/..%2Fadmin",
        "https://api.example.com/v1/..%5cadmin",
        "https://api.example.com/v1/%2e%2e",
        "https://api.example.com/v1/../admin",
        "https://api.example.com/v1x/items",
        "https://api.example.com/admin",
        "https://api.example.com/v1/%zz",
        "https://api.example.com/v1/..;/admin",
        "https://api.example.com/v1/..;jsessionid=1/admin",
        "https://api.example.com/v1/%2e%2e;/admin",
    ] {
        assert_eq!(
            scope.check(&Method::GET, &url(input)),
            Err(Code::HostPathNotAllowed),
            "{input}"
        );
    }
}

#[test]
fn a_prefix_matches_whole_decoded_segments() {
    let scope = prefixed(&["/v1/", "/files/a%20b"]);
    for input in [
        "https://api.example.com/v1",
        "https://api.example.com/v1/",
        "https://api.example.com/v1/items/7",
        "https://api.example.com/%761/items",
        "https://api.example.com/files/a%20b/c",
    ] {
        assert_eq!(scope.check(&Method::GET, &url(input)), Ok(()), "{input}");
    }
}

#[test]
fn no_prefixes_means_no_narrowing() {
    let scope = Scope::default();
    assert_eq!(
        scope.check(&Method::DELETE, &url("https://api.example.com/a%2Fb")),
        Ok(())
    );
}

#[test]
fn a_read_connection_admits_only_safe_methods() {
    let scope = Scope {
        mode: Mode::Read,
        ..Scope::default()
    };
    for allowed in [Method::GET, Method::HEAD, Method::OPTIONS] {
        assert_eq!(
            scope.check(&allowed, &url("https://api.example.com/")),
            Ok(())
        );
    }
    for refused in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert_eq!(
            scope.check(&refused, &url("https://api.example.com/")),
            Err(Code::HostMethodNotAllowed)
        );
    }
}

#[test]
fn a_method_list_narrows() {
    let scope = Scope {
        methods: vec![Method::GET],
        ..Scope::default()
    };
    assert_eq!(
        scope.check(&Method::POST, &url("https://api.example.com/")),
        Err(Code::HostMethodNotAllowed)
    );
}

#[test]
fn the_connection_row_form_deserializes() {
    let scope: Scope =
        serde_json::from_str(r#"{"methods":["GET"],"path_prefixes":["/v1"],"mode":"read"}"#)
            .unwrap();
    assert_eq!(scope.mode, Mode::Read);
    assert!(serde_json::from_str::<Scope>(r#"{"methods":["CONNECT"]}"#).is_err());
    assert!(serde_json::from_str::<Scope>(r#"{"other":1}"#).is_err());
}

#[test]
fn only_plain_methods_are_sent() {
    for refused in ["CONNECT", "TRACE", "get", "PROPFIND", ""] {
        assert_eq!(
            method::parse(refused),
            Err(Code::HostMethodNotAllowed),
            "{refused}"
        );
    }
    assert_eq!(method::parse("PATCH"), Ok(Method::PATCH));
}
