//! The requests of `vectors/canonical-secrets.json`, by name ([`accepted`]), and the texts a reader
//! refuses ([`refused`]).

mod refused;

use bma_canon::{
    CanonicalRequest, ItemVersion, Json, MAX_FIELD_NAME, MAX_FIELD_VALUE, MAX_FIELDS,
    RequestContext, SecretRole, SecretUse, http_request, mcp_request, sql_request,
};
pub use refused::refused;

use crate::common::{context, post};

pub const URL: &str = "https://api.example.com/v1/items";
pub const ITEM: &str = "0192f0c0-5555-7000-8000-000000000005";
pub const OTHER: &str = "0192f0c0-6666-7000-8000-000000000006";

/// A single sealed value used as the connection's credential.
pub fn single(version: u64) -> SecretUse {
    SecretUse::new(SecretRole::Connection, ITEM.to_owned(), version)
}

pub fn form(version: u64, fields: &[(&str, &str)]) -> SecretUse {
    let owned = |(name, value): &(&str, &str)| ((*name).to_owned(), (*value).to_owned());
    SecretUse {
        fields: Some(fields.iter().map(owned).collect()),
        ..single(version)
    }
}

pub fn as_role(role: SecretRole, item: &str, version: u64) -> SecretUse {
    SecretUse::new(role, item.to_owned(), version)
}

pub fn env(name: &str) -> SecretRole {
    SecretRole::Env(name.to_owned())
}

pub fn with(secrets: Vec<SecretUse>) -> RequestContext {
    RequestContext {
        secrets,
        ..context()
    }
}

pub fn using(secrets: Vec<SecretUse>) -> CanonicalRequest {
    http_request(&with(secrets), "POST", URL, &[], b"{}").unwrap()
}

pub fn posting(form: SecretUse) -> CanonicalRequest {
    using(vec![form])
}

pub fn accepted() -> Vec<(&'static str, CanonicalRequest)> {
    let token_set = format!("oauth-{}", "0a".repeat(20));
    let adapter = ItemVersion {
        item: OTHER.to_owned(),
        version: 4,
    };
    let mut every = vec![single(1), as_role(SecretRole::Proxy, OTHER, 1)];
    every.extend((0..64).map(|n| as_role(env(&format!("V_{n}")), ITEM, 1)));
    let link = "https://s3.example.com/files/a.txt?X-Amz-Expires=600&content-length=5";
    let upload = [("content-type", "text/plain"), ("if-none-match", "*")];
    let longest_name = "n".repeat(MAX_FIELD_NAME);
    let (longest, two_byte) = ("a".repeat(MAX_FIELD_VALUE), "é".repeat(MAX_FIELD_VALUE / 2));
    let names: Vec<String> = (0..MAX_FIELDS).map(|n| format!("field_{n}")).collect();
    let most: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), "x")).collect();
    let login = with(vec![form(
        1,
        &[("database", "app"), ("username", "tenant_a")],
    )]);
    let database = "postgres://db.example.com:5432/app";
    let one = |value: &str| posting(form(1, &[("tenant", value)]));
    vec![
        ("no-secret-is-no-member", post(URL, &[], b"{}")),
        ("a-single-value", using(vec![single(1)])),
        ("another-version-of-it", using(vec![single(2)])),
        (
            "another-secret",
            using(vec![as_role(SecretRole::Connection, OTHER, 1)]),
        ),
        (
            "a-database-password",
            sql_request(&with(vec![single(1)]), database, "SELECT 1", &[], None).unwrap(),
        ),
        (
            "a-connection-and-its-proxy",
            using(vec![single(1), as_role(SecretRole::Proxy, OTHER, 3)]),
        ),
        (
            "a-proxy-login-alone",
            using(vec![as_role(SecretRole::Proxy, OTHER, 3)]),
        ),
        (
            "a-managers-reference",
            using(vec![SecretUse {
                adapter: Some(adapter),
                ..single(1)
            }]),
        ),
        (
            "an-upstream-sign-in",
            using(vec![SecretUse {
                token_set: Some(token_set),
                ..single(2)
            }]),
        ),
        (
            "a-local-servers-variables",
            mcp_request(
                &with(vec![
                    as_role(env("GITHUB_TOKEN"), ITEM, 1),
                    as_role(env("API_KEY"), OTHER, 2),
                ]),
                "mcp+https://stdio.example.com/server#tool",
                &Json::Object(Vec::new()),
            )
            .unwrap()
            .request,
        ),
        ("the-most-secrets", using(every)),
        (
            "a-signed-upload",
            http_request(&with(vec![single(1)]), "PUT", link, &upload, b"").unwrap(),
        ),
        ("a-form-that-uses-no-plain-field", posting(form(1, &[]))),
        ("a-tenant", one("acme")),
        ("another-tenant", one("globex")),
        ("another-version", posting(form(2, &[("tenant", "acme")]))),
        (
            "the-last-version",
            posting(form(9_007_199_254_740_991, &[])),
        ),
        (
            "another-item",
            posting(SecretUse {
                sealed: ItemVersion {
                    item: OTHER.to_owned(),
                    version: 1,
                },
                ..form(1, &[("tenant", "acme")])
            }),
        ),
        (
            "a-database-login",
            sql_request(&login, database, "DROP TABLE accounts", &[], None).unwrap(),
        ),
        (
            "names-sorted-by-code-unit",
            posting(form(
                1,
                &[("a_b", "3"), ("ab", "4"), ("a", "1"), ("a1", "2")],
            )),
        ),
        ("an-empty-value", one("")),
        ("spaces-are-kept", one(" acme ")),
        ("escapes", one("\"\\/")),
        ("beyond-the-basic-plane", one("Zürich 😀")),
        ("composed", one("caf\u{e9}")),
        ("decomposed-is-another-value", one("cafe\u{301}")),
        ("a-no-break-space", one("acme\u{a0}corp")),
        (
            "the-longest-name",
            posting(form(1, &[(&longest_name, "x")])),
        ),
        ("the-longest-value", one(&longest)),
        ("the-longest-value-in-bytes", one(&two_byte)),
        ("the-most-fields", posting(form(1, &most))),
    ]
}
