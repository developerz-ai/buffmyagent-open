//! The envelope: round trips, every address and AAD edit refused, strict bytes, the rules checked
//! at seal, and no secret in any `Debug`.
#![cfg(test)]

mod common;
mod managed_support;

use bma_types::Code;
use bma_vault::managed::envelope::{MAX_HEADER, seal_envelope_with_nonce};
use bma_vault::managed::{DataKey, DkId, open_envelope, peek_envelope, seal_envelope};
use managed_support::fixed::{envelope, mismatched, tampered_hosts};
use managed_support::{
    ITEM, ORG, OTHER_ITEM, OTHER_ORG, ROOT_VERSION, VALUE, at, bare, data_key, dk_id, here, plain,
    released, split, stream, value, with_header,
};

fn open(bytes: &[u8]) -> Result<bma_vault::managed::ManagedPlain, Code> {
    open_envelope(bytes, &here(), &data_key())
}

#[test]
fn managed_envelope_round_trips_and_peeks_without_a_key() {
    let sealed = seal_envelope(
        &plain(VALUE),
        &here(),
        &data_key(),
        ROOT_VERSION,
        &dk_id(),
        &mut stream(0x50, 12),
    )
    .unwrap();
    let opened = open(&sealed).unwrap();
    assert_eq!(value(&opened), VALUE);
    assert_eq!(opened.signed_gates, plain(VALUE).signed_gates);
    let header = peek_envelope(&sealed).unwrap();
    assert_eq!(header.root_version, ROOT_VERSION);
    assert_eq!(header.dk_id, dk_id());
    assert_eq!(header.aad.address, here());
    assert_eq!(header.aad.hosts, ["api.example.com"]);
    assert_eq!(header.aad.field_names, ["value"]);
    assert_eq!(header.aad_sha256, header.aad.sha256().unwrap());
    let item = opened.into_item_plain();
    assert_eq!(item.created_by, managed_support::USER);
    assert!(matches!(item.content, bma_vault::Content::Value(ref v) if v.expose() == VALUE));
}

#[test]
fn managed_envelope_without_gates_writes_null() {
    let sealed =
        seal_envelope_with_nonce(&bare(VALUE), &here(), &data_key(), 1, &dk_id(), &[0; 12])
            .unwrap();
    let (_, header, _, _) = split(&sealed);
    let header = std::str::from_utf8(header).unwrap();
    assert!(header.contains(r#""extension_keys_sha256":[],"field_names":["value"]"#));
    assert!(header.contains(r#""signed_gates":null"#));
    assert!(open(&sealed).is_ok());
}

#[test]
fn managed_envelope_moved_to_another_address_does_not_open() {
    let sealed = envelope();
    for other in [
        at(OTHER_ORG, ITEM, 3),
        at(ORG, OTHER_ITEM, 3),
        at(ORG, ITEM, 2),
        at(ORG, ITEM, 4),
    ] {
        let refused = open_envelope(&sealed, &other, &data_key()).err();
        assert_eq!(refused, Some(Code::SecretDecryptFailed), "{other:?}");
    }
    let other_key = DataKey::from_bytes(&[0x99; 32]).unwrap();
    assert_eq!(
        open_envelope(&sealed, &here(), &other_key).err(),
        Some(Code::SecretDecryptFailed)
    );
}

#[test]
fn managed_envelope_aad_edits_are_refused() {
    assert_eq!(
        open(&tampered_hosts()).err(),
        Some(Code::SecretDecryptFailed)
    );
    assert_eq!(open(&mismatched()).err(), Some(Code::SecretDecryptFailed));
    let sealed = envelope();
    let (_, header, _, _) = split(&sealed);
    let header = std::str::from_utf8(header).unwrap();
    // The version relabelled in the header as well as the request: the GCM tag fails.
    let relabelled = with_header(
        &sealed,
        header.replace("\"version\":3", "\"version\":4").as_bytes(),
    );
    assert_eq!(
        open_envelope(&relabelled, &at(ORG, ITEM, 4), &data_key()).err(),
        Some(Code::SecretDecryptFailed)
    );
    for (from, to) in [
        ("\"signed_gates\":{", "\"signed_gates\":null,\"x\":{"),
        ("\"ports\":[443]", "\"ports\":[8443]"),
        (
            "\"classes\":[\"destroy_data\",\"payment\"]",
            "\"classes\":[\"payment\"]",
        ),
    ] {
        let edited = with_header(&sealed, header.replace(from, to).as_bytes());
        assert!(open(&edited).is_err(), "{to}");
    }
}

#[test]
fn managed_envelope_bytes_are_strict() {
    let sealed = envelope();
    let mut format = sealed.clone();
    format[0] = 0x01;
    assert_eq!(open(&format).err(), Some(Code::SecretFormatUnsupported));
    let mut suite = sealed.clone();
    suite[1] = 0x02;
    assert_eq!(open(&suite).err(), Some(Code::SecretFormatUnsupported));
    let mut long = sealed.clone();
    long[22..26].copy_from_slice(&u32::try_from(MAX_HEADER + 1).unwrap().to_be_bytes());
    assert_eq!(
        peek_envelope(&long).err(),
        Some(Code::SecretFormatUnsupported)
    );
    let mut trailing = sealed.clone();
    trailing.push(0);
    assert_eq!(open(&trailing).err(), Some(Code::SecretDecryptFailed));
    for cut in [0, 1, 2, 10, 26, 40, sealed.len() - 1] {
        assert!(open(&sealed[..cut]).is_err(), "cut at {cut}");
    }
    let mut dk = sealed.clone();
    dk[6] ^= 1;
    // dk_id is not in the AAD: it names the key, and the sidecar compares it with the pointer.
    let mut named = [0x33; 16];
    named[0] ^= 1;
    assert_eq!(peek_envelope(&dk).unwrap().dk_id, DkId(named));
    let (_, header, _, _) = split(&sealed);
    let spaced = String::from_utf8(header.to_vec())
        .unwrap()
        .replacen(':', ": ", 1);
    assert_eq!(
        peek_envelope(&with_header(&sealed, spaced.as_bytes())).err(),
        Some(Code::SecretFormatUnsupported)
    );
}

#[test]
fn managed_envelope_refuses_an_extension_switch_on_a_guarded_tag() {
    for tag in ["prod", "production", "payments", "deploy"] {
        let mut guarded = released(VALUE);
        guarded.tags = vec![tag.into()];
        let refused = seal_envelope(
            &guarded,
            &here(),
            &data_key(),
            1,
            &dk_id(),
            &mut stream(0, 12),
        );
        assert_eq!(refused.err(), Some(Code::SecretValueInvalid), "{tag}");
        guarded.extension_keys_sha256.clear();
        assert!(
            seal_envelope(
                &guarded,
                &here(),
                &data_key(),
                1,
                &dk_id(),
                &mut stream(0, 12)
            )
            .is_ok()
        );
    }
}

/// A value that may be released to an extension has no gate the app cannot lower: the two
/// switches never seal together. That an entry which claims both does not open is the reject
/// vector `entry-extension-switch-with-signed-gates`.
#[test]
fn managed_envelope_refuses_the_extension_switch_beside_signed_gates() {
    let seal = |plain: &bma_vault::managed::ManagedPlain| {
        seal_envelope(plain, &here(), &data_key(), 1, &dk_id(), &mut stream(0, 12))
    };
    let mut both = released(VALUE);
    both.signed_gates = plain(VALUE).signed_gates;
    assert_eq!(seal(&both).err(), Some(Code::SecretValueInvalid));
    assert!(seal(&released(VALUE)).is_ok() && seal(&plain(VALUE)).is_ok());
}

#[test]
fn managed_envelope_refuses_a_binding_or_nonce_outside_its_rule() {
    let mut no_hosts = plain(VALUE);
    no_hosts.binding.hosts.clear();
    let mut short_nonce = plain(VALUE);
    short_nonce.entry_nonce = "abc".into();
    let mut slash_nonce = plain(VALUE);
    slash_nonce.entry_nonce = "../../consumed/aaaaaaaaaaaaaaaaaaaa".into();
    let mut unsorted = plain(VALUE);
    unsorted.extension_keys_sha256 = vec!["f".repeat(64), "0".repeat(64)];
    for bad in [no_hosts, short_nonce, slash_nonce, unsorted] {
        let refused = seal_envelope(&bad, &here(), &data_key(), 1, &dk_id(), &mut stream(0, 12));
        assert_eq!(refused.err(), Some(Code::SecretValueInvalid));
    }
    assert_eq!(
        seal_envelope(
            &plain(VALUE),
            &at(ORG, ITEM, 0),
            &data_key(),
            1,
            &dk_id(),
            &mut stream(0, 12)
        )
        .err(),
        Some(Code::SecretValueInvalid)
    );
}

#[test]
fn managed_secrets_never_print() {
    let value = b"canary-value-0042";
    let printed = format!(
        "{:?} {:?} {:?} {:?}",
        plain(value),
        data_key(),
        managed_support::org_key(),
        managed_support::root()
    );
    assert!(!printed.contains("canary"), "{printed}");
    assert!(!printed.contains(&managed_support::fixed::base64url(value)));
    assert!(!printed.contains(&managed_support::hex(&[0x32; 32])));
    assert!(!printed.contains(&managed_support::hex(&[0x31; 32])));
    assert!(!printed.contains(&managed_support::hex(&[0x35; 32])));
}
