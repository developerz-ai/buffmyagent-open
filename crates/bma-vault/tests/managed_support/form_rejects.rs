//! The reject cases of a sealed credential form's entry (slice 104/27), for
//! `vectors/managed-vault-v1.json`: the genuine entry forwarded with another link or request,
//! and entries a hostile page seals itself.

use bma_vault::format::hex;
use bma_vault::managed::EntryLink;
use serde_json::{Value, json};

use super::forms::{LINK, REQUEST, form_entry, form_info, form_link, password_value, token_value};
use super::*;

/// Seals any plaintext text as an entry from `link`, as a hostile page could.
fn raw_linked(link: Option<&EntryLink>, text: &[u8]) -> Vec<u8> {
    let info = form_info().to_bytes_from(link).unwrap();
    let (enc, sealed) = bma_vault::hpke::seal_with_ephemeral(
        entry_key().public_key(),
        &info,
        &[],
        text,
        &ephemeral(),
    )
    .unwrap();
    [&[0x02, 0x01][..], &enc, &sealed].concat()
}

fn case(name: &str, entry: &[u8], link: Option<&EntryLink>, code: &str) -> Value {
    json!({ "name": name, "kind": "form_entry", "entry": hex(entry), "org": ORG, "secret": ITEM,
            "version": 3, "key_id": KEY_ID, "link": link.map(|from| from.link.clone()),
            "request": link.and_then(|from| from.request.clone()), "code": code })
}

pub fn rejects(plain: &str) -> Value {
    let good = form_link();
    let token = format!(r#""api_key":"{}""#, fixed::base64url(&token_value()));
    let password = format!(r#","password":"{}""#, fixed::base64url(&password_value()));
    assert!(plain.contains(&token) && plain.contains(&password));
    let other_request = EntryLink {
        request: Some(LINK.into()),
        ..form_link()
    };
    let other_link = EntryLink {
        link: REQUEST.into(),
        ..form_link()
    };
    let no_request = EntryLink {
        request: None,
        ..form_link()
    };
    let sealed = form_entry();
    let moved =
        |name: &str, link: Option<&EntryLink>| case(name, &sealed, link, "X_SECRET_DECRYPT_FAILED");
    let built = |name: &str, text: String, code: &str| {
        case(
            name,
            &raw_linked(Some(&good), text.as_bytes()),
            Some(&good),
            code,
        )
    };
    let typed = r#"{"label":"Password","name":"password","type":"password"}"#;
    json!([
        moved("form-entry-other-request", Some(&other_request)),
        moved("form-entry-other-link", Some(&other_link)),
        moved("form-entry-request-dropped", Some(&no_request)),
        moved("form-entry-without-its-link", None),
        // A `password` typed field left out of the sealed set.
        built(
            "form-entry-forced-type-left-plain",
            plain.replace(&password, ""),
            "X_SECRET_VALUE_INVALID"
        ),
        // A field named by a secret word, typed as plain text and left out.
        built(
            "form-entry-forced-name-left-plain",
            plain.replace(&password, "").replace(
                typed,
                &typed.replace(r#""type":"password""#, r#""type":"text""#)
            ),
            "X_SECRET_VALUE_INVALID"
        ),
        built(
            "form-entry-short-field",
            plain.replace(&token, r#""api_key":"YWJj""#),
            "X_SECRET_VALUE_INVALID"
        ),
        // A line break in a field that is not a multi-line type.
        built(
            "form-entry-line-break-in-token",
            plain.replace(&token, r#""api_key":"bWFkZQp1cA""#),
            "X_SECRET_VALUE_INVALID"
        ),
        // Both shapes at once: a `value` beside `fields`.
        built(
            "form-entry-value-and-fields",
            plain.replace(
                r#""tags":["billing-api"]"#,
                r#""tags":["billing-api"],"value":"bWFkZS11cA""#
            ),
            "X_SECRET_FORMAT_UNSUPPORTED"
        ),
        built(
            "form-entry-unknown-rule-kind",
            plain.replace(r#""kind":"basic""#, r#""kind":"cookie""#),
            "X_SECRET_FORMAT_UNSUPPORTED"
        ),
    ])
}
