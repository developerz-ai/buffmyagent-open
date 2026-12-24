//! The sealed credential form's part of `vectors/managed-vault-v1.json` (slice 104/27): the
//! fields plaintext, its entry bound to a setup link, its envelope and display envelope, the
//! carry of one more field, and the reject cases. Built from the same fixed keys as the rest.

use bma_vault::format::{hex, sha256_hex};
use bma_vault::managed::carry::{CarryStatement, carry};
use bma_vault::managed::envelope::seal_envelope_with_nonce;
use bma_vault::managed::mask::seal_display_with_nonce;
use bma_vault::managed::{
    EntryInfo, EntryLink, FieldType, FormField, InjectRules, ManagedContent, ManagedPlain,
    SealedFields, peek_envelope, seal_linked_entry,
};
use bma_vault::{Injection, ItemBinding, SecretValue};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::*;

const FORM_NONCE: [u8; 12] = [0x3b; 12];
const DISPLAY_NONCE: [u8; 12] = [0x3c; 12];
const CARRY_NONCE: [u8; 12] = [0x3d; 12];
/// 16 bytes 0x10..0x1f in base64url: the carried entry's nonce.
const CARRY_ENTRY_NONCE: &str = "EBESExQVFhcYGRobHB0eHw";
pub const REQUEST: &str = "0192f0c0-9999-7000-8000-000000000009";
pub const LINK: &str = "0192f0c0-aaaa-7000-8000-00000000000a";
/// A made-up value of 24 characters for the `token` field: its last 4 are shown.
pub fn token_value() -> Vec<u8> {
    ["made", "up", "plain", "words", "wxyz"]
        .join("-")
        .into_bytes()
}

/// A made-up value for the `password` field: nothing of it is shown.
pub fn password_value() -> Vec<u8> {
    ["made", "up", "plain", "phrase"].join("-").into_bytes()
}
pub const RULES: &str = r#"[{"kind":"header","name":"x-api-key","template":"{{api_key}}"},{"kind":"basic","password":"password","username":"username"}]"#;

/// The value typed when `username` is raised.
pub fn raised_value() -> Vec<u8> {
    b"made-up-user-name".to_vec()
}

fn secret(value: &[u8]) -> SecretValue {
    SecretValue::new(Zeroizing::new(value.to_vec())).unwrap()
}

fn field(name: &str, label: &str, kind: FieldType) -> FormField {
    FormField {
        name: name.into(),
        label: label.into(),
        kind,
    }
}

fn form_of(fields: SealedFields, nonce: &str) -> ManagedPlain {
    ManagedPlain {
        content: ManagedContent::Fields(fields),
        binding: ItemBinding {
            hosts: vec!["api.example.com".into()],
            ports: vec![443],
            allow_private: false,
            database: None,
        },
        inject: Injection::Rules,
        tags: vec!["billing-api".into()],
        signed_gates: None,
        extension_keys_sha256: vec![],
        entry_nonce: nonce.into(),
        entered_by: USER.into(),
        entered_at: NOW,
    }
}

/// The sample form: a sealed token, a sealed password and a plain user name.
pub fn form_plain() -> ManagedPlain {
    let fields = SealedFields::new(
        vec![
            ("api_key".into(), secret(&token_value())),
            ("password".into(), secret(&password_value())),
        ],
        vec![
            field("api_key", "API key", FieldType::Token),
            field("password", "Password", FieldType::Password),
            field("username", "User", FieldType::Username),
        ],
        InjectRules::from_text(RULES).unwrap(),
        Some(REQUEST.into()),
    )
    .unwrap();
    form_of(fields, ENTRY_NONCE)
}

/// An entry that raises the sample's plain `username`, stating the sample's hosts and rules.
pub fn raised_entry() -> ManagedPlain {
    let fields = SealedFields::new(
        vec![("username".into(), secret(&raised_value()))],
        vec![field("username", "User", FieldType::Username)],
        InjectRules::from_text(RULES).unwrap(),
        None,
    )
    .unwrap();
    form_of(fields, CARRY_ENTRY_NONCE)
}

pub fn form_info() -> EntryInfo {
    info(here(), KEY_ID)
}

/// The setup link the sample entry came from.
pub fn form_link() -> EntryLink {
    EntryLink {
        link: LINK.into(),
        request: Some(REQUEST.into()),
    }
}

pub fn form_entry() -> Vec<u8> {
    let (info, link) = (form_info(), form_link());
    seal_linked_entry(
        &entry_public(),
        (&info, Some(&link)),
        &form_plain(),
        &ephemeral(),
    )
    .unwrap()
}

pub fn form_envelope() -> Vec<u8> {
    let plain = form_plain();
    seal_envelope_with_nonce(
        &plain,
        &here(),
        &data_key(),
        ROOT_VERSION,
        &dk_id(),
        &FORM_NONCE,
    )
    .unwrap()
}

pub fn display_envelope() -> Vec<u8> {
    seal_display_with_nonce(
        &form_plain(),
        &here(),
        &data_key(),
        &dk_id(),
        &DISPLAY_NONCE,
    )
    .unwrap()
}

/// The next version: the sample with the raised field carried in.
pub fn carried_envelope() -> Vec<u8> {
    let next = at(ORG, ITEM, 4);
    let plain = carry(form_plain(), raised_entry()).unwrap();
    seal_envelope_with_nonce(
        &plain,
        &next,
        &data_key(),
        ROOT_VERSION,
        &dk_id(),
        &CARRY_NONCE,
    )
    .unwrap()
}

/// What an approver signs to let the sample's `username` be raised, were it under signed gates.
pub fn carry_statement() -> CarryStatement {
    CarryStatement {
        address: at(ORG, ITEM, 4),
        fields: vec!["username".into()],
        entry_sha256: sha256_hex(b"the entry's ciphertext"),
        exp: NOW + 300,
    }
}

/// The `form` member of the vectors file.
pub fn vectors() -> Value {
    let envelope = form_envelope();
    let header = peek_envelope(&envelope).unwrap();
    let (_, aad, _, _) = split(&envelope);
    let plain = envelope_text(&envelope);
    let carried = carried_envelope();
    let carried_header = peek_envelope(&carried).unwrap();
    let (_, carried_aad, _, _) = split(&carried);
    let display = display_envelope();
    json!({
        "inputs": {
            "request": REQUEST, "link": LINK, "rules": RULES,
            "fields": [
                { "hex": hex(&token_value()), "name": "api_key" },
                { "hex": hex(&password_value()), "name": "password" },
            ],
        },
        "entry": {
            "info": String::from_utf8(form_info().to_bytes_from(Some(&form_link())).unwrap())
                .unwrap(),
            "plain": plain.clone(), "sealed": hex(&form_entry()),
        },
        "envelope": {
            "aad": String::from_utf8(aad.to_vec()).unwrap(),
            "aad_sha256": hex(&header.aad_sha256), "nonce": hex(&FORM_NONCE),
            "plain": plain.clone(), "bytes": hex(&envelope),
        },
        "display": {
            "aad": format!(
                r#"{{"ctx":"bma-managed/v1/display","org":"{ORG}","secret":"{ITEM}","version":3}}"#
            ),
            "nonce": hex(&DISPLAY_NONCE), "plain": r#"{"last4":{"api_key":"wxyz"}}"#,
            "bytes": hex(&display),
        },
        "carry": {
            "version": 4,
            "entry_plain": envelope_text(&seal_envelope_with_nonce(
                &raised_entry(), &here(), &data_key(), ROOT_VERSION, &dk_id(), &CARRY_NONCE,
            ).unwrap()),
            "aad": String::from_utf8(carried_aad.to_vec()).unwrap(),
            "aad_sha256": hex(&carried_header.aad_sha256), "nonce": hex(&CARRY_NONCE),
            "plain": envelope_text(&carried), "bytes": hex(&carried),
            "statement": String::from_utf8(carry_statement().to_bytes().unwrap()).unwrap(),
        },
        "rejects": super::form_rejects::rejects(&plain),
    })
}
