//! Known answers of a sealed credential form (slice 104/27): the `form` member of
//! `vectors/managed-vault-v1.json`. Each output opens under the `info` or AAD written out as
//! text in the file, the carried version is the old one plus the raised field, and each reject
//! case is refused with its code.
#![cfg(test)]

mod common;
mod managed_support;

use std::fs;
use std::path::PathBuf;

use bma_vault::hpke::{self, KeyPair};
use bma_vault::managed::form_check::check_sealing;
use bma_vault::managed::mask::{open_display, peek_display};
use bma_vault::managed::{
    CarryStatement, DataKey, EntryLink, ManagedContent, ManagedPlain, open_envelope,
    open_linked_entry, peek_envelope,
};
use managed_support::forms::{carry_statement, password_value, raised_value, token_value};
use managed_support::{ITEM, KEY_ID, ORG, at, gcm, here, hex, info, unhex};
use serde_json::Value;

fn file() -> Value {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors/managed-vault-v1.json");
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("{key} is missing"))
}

fn link_of(value: &Value) -> Option<EntryLink> {
    Some(EntryLink {
        link: value["link"].as_str()?.to_owned(),
        request: value["request"].as_str().map(str::to_owned),
    })
}

fn sealed(plain: &ManagedPlain, name: &str) -> Vec<u8> {
    let ManagedContent::Fields(fields) = &plain.content else {
        panic!("a form");
    };
    fields.value(name).unwrap().expose().to_vec()
}

fn data_key(file: &Value) -> DataKey {
    DataKey::from_bytes(&unhex(text(&file["inputs"], "data_key"))).unwrap()
}

#[test]
fn managed_form_entry_opens_with_the_written_info() {
    let file = file();
    let form = &file["form"];
    let sealed_entry = unhex(text(&form["entry"], "sealed"));
    let key = KeyPair::derive(&unhex(text(&file["inputs"], "entry_ikm"))).unwrap();
    let enc = sealed_entry[2..67].try_into().unwrap();
    let info_text = text(&form["entry"], "info");
    let plain = hpke::open(&key, &enc, info_text.as_bytes(), &[], &sealed_entry[67..]).unwrap();
    assert_eq!(
        std::str::from_utf8(&plain).unwrap(),
        text(&form["entry"], "plain")
    );
    assert!(info_text.contains(r#""link":""#) && info_text.contains(r#""request":""#));
    let from = link_of(&form["inputs"]).unwrap();
    let opened =
        open_linked_entry(&key, (&info(here(), KEY_ID), Some(&from)), &sealed_entry).unwrap();
    assert_eq!(sealed(&opened, "api_key"), token_value());
    assert_eq!(sealed(&opened, "password"), password_value());
    assert_eq!(opened.request(), from.request.as_deref());
}

#[test]
fn managed_form_envelope_and_display_open_under_the_written_aad() {
    let file = file();
    let form = &file["form"];
    let bytes = unhex(text(&form["envelope"], "bytes"));
    let aad = text(&form["envelope"], "aad");
    assert_eq!(
        &bytes[26..26 + aad.len()],
        aad.as_bytes(),
        "header in clear"
    );
    for member in [
        r#""field_names":["api_key","password"]"#,
        r#""request":""#,
        r#""inject_sha256":""#,
    ] {
        assert!(aad.contains(member), "{member}");
    }
    let rest = &bytes[26 + aad.len()..];
    let key = unhex(text(&file["inputs"], "data_key"));
    let plain = gcm(&key, &rest[..12], aad.as_bytes(), &rest[12..], false);
    assert_eq!(
        String::from_utf8(plain).unwrap(),
        text(&form["envelope"], "plain")
    );
    let header = peek_envelope(&bytes).unwrap();
    assert_eq!(
        hex(&header.aad_sha256),
        text(&form["envelope"], "aad_sha256")
    );
    let opened = open_envelope(&bytes, &here(), &data_key(&file)).unwrap();
    assert_eq!(sealed(&opened, "api_key"), token_value());

    let display = unhex(text(&form["display"], "bytes"));
    assert_eq!(&display[..2], [0x02, 0x01]);
    assert_eq!(hex(&display[2..18]), text(&file["inputs"], "dk_id"));
    assert_eq!(hex(&display[18..30]), text(&form["display"], "nonce"));
    let shown = gcm(
        &key,
        &display[18..30],
        text(&form["display"], "aad").as_bytes(),
        &display[30..],
        false,
    );
    assert_eq!(
        String::from_utf8(shown).unwrap(),
        text(&form["display"], "plain")
    );
    assert_eq!(
        peek_display(&display).unwrap().to_hex(),
        text(&file["inputs"], "dk_id")
    );
    let opened = open_display(&display, &here(), &data_key(&file)).unwrap();
    assert_eq!(opened, [("api_key".to_owned(), Some("wxyz".to_owned()))]);
    // Another version, org or secret: it does not open.
    for other in [at(ORG, ITEM, 4), at(managed_support::OTHER_ORG, ITEM, 3)] {
        assert!(open_display(&display, &other, &data_key(&file)).is_err());
    }
}

#[test]
fn managed_form_carry_is_the_old_version_plus_the_raised_field() {
    let file = file();
    let carry = &file["form"]["carry"];
    let next = at(ORG, ITEM, carry["version"].as_u64().unwrap());
    let opened = open_envelope(&unhex(text(carry, "bytes")), &next, &data_key(&file)).unwrap();
    let ManagedContent::Fields(fields) = &opened.content else {
        panic!("a form");
    };
    assert_eq!(fields.names(), ["api_key", "password", "username"]);
    assert_eq!(sealed(&opened, "username"), raised_value());
    assert_eq!(sealed(&opened, "api_key"), token_value());
    assert_eq!(opened.request(), None, "the request is the carried entry's");
    let aad = text(carry, "aad");
    let before = text(&file["form"]["envelope"], "aad");
    let digest = |aad: &str| aad.split(r#""inject_sha256":""#).nth(1).unwrap()[..64].to_owned();
    assert_eq!(digest(aad), digest(before), "the rules moved");
    assert!(aad.contains(r#""hosts":["api.example.com"]"#));
}

#[test]
fn managed_form_carry_statement_reads_in_its_one_spelling() {
    let file = file();
    let shown = text(&file["form"]["carry"], "statement");
    assert_eq!(
        CarryStatement::from_bytes(shown.as_bytes()).unwrap(),
        carry_statement()
    );
    let digest = &carry_statement().entry_sha256;
    for other in [
        shown.replace("bma.managed-carry.v1", "bma.managed-gate-change.v1"),
        shown.replace(r#"["username"]"#, "[]"),
        shown.replace(r#"["username"]"#, r#"["username","account"]"#),
        shown.replace(r#"["username"]"#, r#"["username","username"]"#),
        shown.replace(r#"["username"]"#, r#"["User"]"#),
        shown.replace(digest.as_str(), &digest.to_uppercase()),
        shown.replace(r#""version":4"#, r#""version":0"#),
        shown.replace(r#""version":4"#, r#""note":"x","version":4"#),
        shown.replace(':', ": "),
    ] {
        assert_ne!(other, shown);
        assert!(
            CarryStatement::from_bytes(other.as_bytes()).is_err(),
            "{other}"
        );
    }
}

#[test]
fn managed_form_rejects_are_refused_with_their_code() {
    let file = file();
    let key = KeyPair::derive(&unhex(text(&file["inputs"], "entry_ikm"))).unwrap();
    let rejects = file["form"]["rejects"].as_array().unwrap();
    assert_eq!(rejects.len(), 10);
    for case in rejects {
        let from = link_of(case);
        let entry = unhex(text(case, "entry"));
        // As the sidecar takes an entry: opened, then its form judged.
        let opened = open_linked_entry(&key, (&info(here(), KEY_ID), from.as_ref()), &entry);
        let refused = opened.and_then(|plain| match &plain.content {
            ManagedContent::Fields(fields) => check_sealing(fields),
            ManagedContent::Value(_) => Ok(()),
        });
        let refused = refused.err();
        assert_eq!(
            refused.map(|code| code.as_str()),
            Some(text(case, "code")),
            "{}",
            text(case, "name")
        );
    }
}
