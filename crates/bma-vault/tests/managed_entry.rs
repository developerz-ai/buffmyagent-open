//! The entry and the entry key's certificate: a client seals only to a key the offline root
//! signed and that is in its dates; an entry opens only for its org, secret, version and key id.
#![cfg(test)]

mod common;
mod managed_support;

use bma_types::{BasicKey, Code};
use bma_vault::Injection;
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::managed::names::entry_key_object;
use bma_vault::managed::{
    EntryCertificate, SignedCertificate, entry_key_aad, open_entry, seal_entry,
};
use managed_support::fixed::entry;
use managed_support::{
    ITEM, KEY_ID, NOT_AFTER, NOT_BEFORE, NOW, ORG, OTHER_ITEM, OTHER_ORG, VALUE, at, certificate,
    entry_key, entry_public, here, info, other_root, plain, raw_entry, root, stream, value,
};

#[test]
fn managed_entry_round_trips() {
    let sealed = seal_entry(
        &entry_public(),
        &info(here(), KEY_ID),
        &plain(VALUE),
        &mut stream(0x60, 32),
    )
    .unwrap();
    assert_eq!(&sealed[..2], [0x02, 0x01]);
    let opened = open_entry(&entry_key(), &info(here(), KEY_ID), &sealed).unwrap();
    assert_eq!(value(&opened), VALUE);
    assert_eq!(opened.entry_nonce, managed_support::ENTRY_NONCE);
    assert_eq!(
        opened.extension_keys_sha256,
        plain(VALUE).extension_keys_sha256
    );
}

#[test]
fn managed_entry_opens_only_for_its_address_and_key() {
    let sealed = entry();
    for (address, key_id) in [
        (at(OTHER_ORG, ITEM, 3), KEY_ID),
        (at(ORG, OTHER_ITEM, 3), KEY_ID),
        (at(ORG, ITEM, 4), KEY_ID),
        (here(), "entry-2025-01"),
    ] {
        let refused = open_entry(&entry_key(), &info(address, key_id), &sealed).err();
        assert_eq!(
            refused,
            Some(Code::SecretDecryptFailed),
            "{address:?} {key_id}"
        );
    }
    let stranger = KeyPair::derive(&[0x77; 32]).unwrap();
    assert!(open_entry(&stranger, &info(here(), KEY_ID), &sealed).is_err());
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    assert!(open_entry(&entry_key(), &info(here(), KEY_ID), &flipped).is_err());
    let mut format = sealed.clone();
    format[0] = 0x01;
    assert_eq!(
        open_entry(&entry_key(), &info(here(), KEY_ID), &format).err(),
        Some(Code::SecretFormatUnsupported)
    );
    assert!(open_entry(&entry_key(), &info(here(), KEY_ID), &sealed[..70]).is_err());
}

#[test]
fn managed_entry_seal_refuses_an_info_for_another_key() {
    let refused = seal_entry(
        &entry_public(),
        &info(here(), "entry-2025-01"),
        &plain(VALUE),
        &mut stream(0, 32),
    );
    assert_eq!(refused.err(), Some(Code::SecretEntryKeyStale));
}

#[test]
fn managed_entry_holds_a_pair_whose_user_name_is_the_key() {
    let here = info(here(), KEY_ID);
    let entry = |value: &[u8], key: BasicKey| {
        let mut plain = managed_support::plain(value);
        plain.inject = Injection::BasicPair { key };
        seal_entry(&entry_public(), &here, &plain, &mut stream(1, 64))
    };
    let sealed = entry(b"token:", BasicKey::Username).unwrap();
    let opened = open_entry(&entry_key(), &here, &sealed).unwrap();
    let key = BasicKey::Username;
    assert_eq!(opened.inject, Injection::BasicPair { key });
    assert_eq!(managed_support::value(&opened), b"token:");
    for (value, key) in [
        (&b"no-colon"[..], BasicKey::Username),
        (b"token:", BasicKey::Both),
    ] {
        assert_eq!(entry(value, key).unwrap_err(), Code::SecretValueInvalid);
    }
    // Sealed by a client that checks nothing: refused when it is opened.
    let text = managed_support::envelope_text(&managed_support::fixed::released_envelope());
    let inject = r#""inject":{"kind":"header","name":"x-api-key","prefix":""}"#;
    for (forged, code) in [
        (
            r#""inject":{"key":"username","kind":"basic_pair"}"#,
            Code::SecretValueInvalid,
        ),
        (
            r#""inject":{"key":"password","kind":"basic_pair"}"#,
            Code::SecretFormatUnsupported,
        ),
        (
            r#""inject":{"kind":"basic_pair"}"#,
            Code::SecretFormatUnsupported,
        ),
    ] {
        let hostile = text.replacen(inject, forged, 1);
        assert_ne!(hostile, text);
        let opened = open_entry(&entry_key(), &here, &raw_entry(&here, hostile.as_bytes()));
        assert_eq!(opened.err(), Some(code), "{forged}");
    }
}

#[test]
fn managed_entry_hostile_plaintexts_are_refused() {
    let good = info(here(), KEY_ID);
    // The sample with the extension switch on.
    let text = managed_support::envelope_text(&managed_support::fixed::released_envelope());
    let gates = managed_support::envelope_text(&managed_support::fixed::envelope());
    let gates = gates.split_once("\"signed_gates\":").unwrap().1;
    let gates = gates.split_once(",\"tags\"").unwrap().0;
    let opens = |text: &str| open_entry(&entry_key(), &good, &raw_entry(&good, text.as_bytes()));
    assert!(opens(&text).is_ok());
    let cases = [
        (
            text.replacen("\"binding\"", "\"bindings\"", 1),
            Code::SecretFormatUnsupported,
        ),
        (
            text.replacen("{\"binding\"", "{\"extra\":1,\"binding\"", 1),
            Code::SecretFormatUnsupported,
        ),
        (
            text.replacen(
                "\"entered_at\":1893456000",
                "\"entered_at\":\"1893456000\"",
                1,
            ),
            Code::SecretFormatUnsupported,
        ),
        (
            text.replacen("\"ports\":[443]", "\"ports\":[0]", 1),
            Code::SecretFormatUnsupported,
        ),
        (text.replacen(':', ": ", 1), Code::SecretFormatUnsupported),
        (
            text.replacen("\"tags\":[\"billing-api\"]", "\"tags\":[\"deploy\"]", 1),
            Code::SecretValueInvalid,
        ),
        // The extension switch beside signed gates.
        (
            text.replacen(
                "\"signed_gates\":null",
                &format!("\"signed_gates\":{gates}"),
                1,
            ),
            Code::SecretValueInvalid,
        ),
    ];
    for (hostile, code) in cases {
        assert_eq!(opens(&hostile).err(), Some(code), "{hostile}");
    }
}

#[test]
fn managed_certificate_verifies_only_under_its_root_and_dates() {
    let signed = root().sign(certificate()).unwrap();
    let wire = signed.to_json_text().unwrap();
    let read = SignedCertificate::from_json_text(&wire).unwrap();
    assert_eq!(read, signed);
    let public = read.verify(&root().public_key(), NOW).unwrap();
    assert_eq!(public.key_id(), KEY_ID);
    assert_eq!(public.public_key(), entry_key().public_key());
    assert!(read.verify(&root().public_key(), NOT_BEFORE).is_ok());
    assert!(read.verify(&root().public_key(), NOT_AFTER).is_ok());
    let stale = Some(Code::SecretEntryKeyStale);
    assert_eq!(
        read.verify(&root().public_key(), NOT_AFTER + 1).err(),
        stale
    );
    assert_eq!(
        read.verify(&root().public_key(), NOT_BEFORE - 1).err(),
        stale
    );
    assert_eq!(read.verify(&other_root().public_key(), NOW).err(), stale);
    let foreign = other_root().sign(certificate()).unwrap();
    assert_eq!(foreign.verify(&root().public_key(), NOW).err(), stale);
    let mut swapped = signed.clone();
    swapped.certificate.public_key = *KeyPair::derive(&[0x78; 32]).unwrap().public_key();
    assert_eq!(swapped.verify(&root().public_key(), NOW).err(), stale);
    let mut renamed = signed;
    renamed.certificate.key_id = "entry-2027-01".into();
    assert_eq!(renamed.verify(&root().public_key(), NOW).err(), stale);
}

#[test]
fn managed_certificate_wire_form_is_strict() {
    let wire = root().sign(certificate()).unwrap().to_json_text().unwrap();
    assert!(wire.starts_with(r#"{"certificate":{"ctx":"bma-managed/v1/entry-cert","key_id":"#));
    for bad in [
        wire.replacen("{\"certificate\"", "{\"extra\":1,\"certificate\"", 1),
        wire.replacen("\"key_id\"", "\"kid\"", 1),
        wire.replacen("bma-managed/v1/entry-cert", "bma-managed/v1/other", 1),
        wire.replacen("\"not_after\":", "\"not_after\":-", 1),
        wire.replacen("\"signature\":\"", "\"signature\":\"AA", 1),
        wire.replacen("\"key_id\":\"entry-2026-01\"", "\"key_id\":\"../etc\"", 1),
        format!("{wire} {{}}"),
        String::new(),
    ] {
        assert_eq!(
            SignedCertificate::from_json_text(&bad).err(),
            Some(Code::SecretEntryKeyStale),
            "{bad}"
        );
    }
    let backwards = EntryCertificate {
        not_before: NOT_AFTER,
        not_after: NOT_BEFORE,
        ..certificate()
    };
    assert_eq!(root().sign(backwards).err(), Some(Code::SecretValueInvalid));
}

#[test]
fn managed_entry_key_rests_under_its_own_aad_and_name() {
    assert_eq!(
        entry_key_aad(KEY_ID).unwrap(),
        br#"{"ctx":"bma-managed/v1/entry-key","key_id":"entry-2026-01"}"#
    );
    assert_eq!(entry_key_object(KEY_ID).unwrap(), "entry/entry-2026-01");
    assert_eq!(entry_key_aad("a/b").err(), Some(Code::SecretValueInvalid));
    let rest = entry_key().secret_bytes();
    let again = KeyPair::from_secret_bytes(&rest[..]).unwrap();
    assert_eq!(again.public_key(), entry_key().public_key());
}
