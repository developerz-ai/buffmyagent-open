//! The operations end to end, the plaintext rules both ways, and that nothing secret prints.
#![cfg(test)]

mod common;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use bma_types::Code;
use bma_vault::envelope::{self, open_device, open_passphrase, open_recovery};
use bma_vault::hpke::{Decapsulator, KeyPair};
use bma_vault::{
    Content, Injection, ItemKey, RecoveryKey, SecretValue, open_item, set_up_vault,
    unwrap_item_key, write_version,
};
use common::{ITEM, ORG, VALUE, address, external_plain, stream, value_of, value_plain};
use zeroize::Zeroizing;

#[test]
fn set_up_then_open_every_envelope_and_write_an_item() {
    let device = KeyPair::derive(&[9; 32]).unwrap();
    let setup = set_up_vault(
        "a long enough passphrase",
        device.public_key(),
        &mut stream(1, 400),
    )
    .unwrap();
    let public = setup.uvk.public();
    assert!(
        open_passphrase(
            &setup.passphrase_envelope,
            "a long enough passphrase",
            &public
        )
        .is_ok()
    );
    assert!(open_device(&setup.device_envelope, &device, &public).is_ok());
    let shown = setup.recovery.to_display();
    assert_eq!(shown.len(), 52 + 12);
    let typed = RecoveryKey::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
    let uvk = open_recovery(&setup.recovery_envelope, &typed, &public).unwrap();

    let helper = KeyPair::derive(&[8; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let version = write_version(
        &uvk,
        &home,
        &value_plain(VALUE),
        &[public.hpke, *helper.public_key()],
        &mut stream(2, 200),
    )
    .unwrap();
    assert_eq!(version.wraps.len(), 2);
    let mut writers = bma_vault::TrustedSigners::new();
    writers.trust(public.signing);
    assert_eq!(version.signer, public.signing);
    bma_vault::verify_version(
        &home,
        &version.ciphertext,
        &version.signer,
        &version.signature,
        &writers,
    )
    .unwrap();
    assert_eq!(
        bma_vault::verify_version(
            &home,
            &version.ciphertext,
            &version.signer,
            &version.signature,
            &bma_vault::TrustedSigners::new()
        ),
        Err(Code::SecretDecryptFailed)
    );
    let elsewhere = address(ORG, ITEM, 2);
    assert!(
        bma_vault::verify_version(
            &elsewhere,
            &version.ciphertext,
            &version.signer,
            &version.signature,
            &writers
        )
        .is_err()
    );
    for (wrap, receiver) in version
        .wraps
        .iter()
        .zip([uvk.decapsulator(), &helper as &dyn Decapsulator])
    {
        let key = unwrap_item_key(&home, wrap, receiver).unwrap();
        assert_eq!(
            value_of(&open_item(&home, &version.ciphertext, &key).unwrap()),
            VALUE
        );
    }
}

#[test]
fn a_passphrase_opens_in_either_unicode_form() {
    let uvk = bma_vault::UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let composed = "caf\u{e9} au lait, s'il vous pla\u{ee}t";
    let decomposed = "cafe\u{301} au lait, s'il vous plai\u{302}t";
    let sealed = envelope::seal_passphrase(
        &uvk,
        decomposed,
        envelope::KdfCost::FLOOR,
        &mut stream(2, 28),
    )
    .unwrap();
    assert!(open_passphrase(&sealed, composed, &uvk.public()).is_ok());
    // Twelve characters after NFC: eleven letters and one combined accent are not enough.
    assert_eq!(
        envelope::check_passphrase("abcdefghije\u{301}"),
        Err(Code::SecretPassphraseWeak)
    );
}

#[test]
fn weak_passphrases_and_bad_recovery_keys_are_refused() {
    let device = KeyPair::derive(&[9; 32]).unwrap();
    assert_eq!(
        set_up_vault("elevenchars", device.public_key(), &mut stream(1, 400)).err(),
        Some(Code::SecretPassphraseWeak)
    );
    assert_eq!(envelope::check_passphrase("twelve chars"), Ok(()));
    let shown = RecoveryKey::generate(&mut stream(3, 32))
        .unwrap()
        .to_display();
    let last = shown.chars().last().unwrap();
    for bad in [
        &shown[..shown.len() - 1],
        "",
        "0000",
        &format!("{}A", shown.as_str()),
    ] {
        assert!(RecoveryKey::parse(bad).is_err(), "{bad}");
    }
    // A non-zero padding bit is another spelling of the same key: refused.
    let respelled = format!(
        "{}{}",
        &shown[..shown.len() - 1],
        if last == 'A' { 'B' } else { 'A' }
    );
    assert!(RecoveryKey::parse(&respelled).is_err());
}

#[test]
fn plaintext_rules_hold_when_sealing() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let seal = |plain| bma_vault::seal_item(&home, &plain, &key, &mut stream(1, 12));
    for len in [0, 3, 64 * 1024 + 1] {
        assert_eq!(
            SecretValue::new(Zeroizing::new(vec![1; len])).unwrap_err(),
            Code::SecretValueInvalid
        );
    }
    let mut plain = external_plain();
    plain.binding.hosts.push("other.example.com".into());
    assert_eq!(
        seal(plain).unwrap_err(),
        Code::SecretValueInvalid,
        "database with two hosts"
    );
    let mut plain = value_plain(VALUE);
    plain.inject = Injection::Header {
        name: "X-Api-Key".into(),
        prefix: String::new(),
    };
    assert_eq!(
        seal(plain).unwrap_err(),
        Code::SecretValueInvalid,
        "uppercase header name"
    );
    let mut plain = value_plain(VALUE);
    plain.tags = vec!["prod".into(), "prod".into()];
    assert_eq!(
        seal(plain).unwrap_err(),
        Code::SecretValueInvalid,
        "duplicate tag"
    );
    let mut plain = value_plain(VALUE);
    plain.binding.hosts = vec!["API.example.com".into()];
    assert_eq!(
        seal(plain).unwrap_err(),
        Code::SecretValueInvalid,
        "uppercase host"
    );
    let mut plain = value_plain(VALUE);
    plain.created_by = "someone".into();
    assert_eq!(
        seal(plain).unwrap_err(),
        Code::SecretValueInvalid,
        "user id"
    );
    let opened = open_item(&home, &seal(external_plain()).unwrap(), &key).unwrap();
    assert!(matches!(opened.content, Content::External(_)));
}

/// Seals arbitrary text as an item plaintext, as a writer that ignores the rules would.
fn forge(text: &str) -> Vec<u8> {
    let aad = format!(r#"{{"ctx":"bma-vault/v1/item","item":"{ITEM}","org":"{ORG}","version":1}}"#);
    let cipher = Aes256Gcm::new_from_slice(&[3; 32]).unwrap();
    let nonce = [7u8; 12];
    let sealed = cipher
        .encrypt(
            &Nonce::<Aes256Gcm>::try_from(&nonce[..]).unwrap(),
            Payload {
                msg: text.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .unwrap();
    [&[1u8, 1][..], &nonce, &sealed].concat()
}

#[test]
fn an_authentic_plaintext_outside_the_rules_is_not_read() {
    let key = ItemKey::from_bytes(&[3; 32]).unwrap();
    let home = address(ORG, ITEM, 1);
    let good = r#"{"binding":{"allow_private":false,"hosts":["api.example.com"],"ports":[443]},"created_at":1,"created_by":"0192f0c0-4444-7000-8000-000000000004","inject":{"type":"bearer"},"kind":"value","tags":[],"value":"AAAAAA"}"#;
    assert!(open_item(&home, &forge(good), &key).is_ok());
    for bad in [
        good.replace(r#""tags":[]"#, r#""tags":[],"extra":1"#),
        good.replace(r#","value":"AAAAAA""#, ""),
        good.replace(r#""kind":"value""#, r#""kind":"external""#),
        good.replace(r#""type":"bearer""#, r#""type":"bearer","name":"x""#),
        good.replace(r#""type":"bearer""#, r#""type":"telepathy""#),
        good.replace("AAAAAA", "AAA"),
        good.replace("AAAAAA", "AAAAAA=="),
        good.replace(r#""ports":[443]"#, r#""ports":[443.5]"#),
        good.replace(r#""ports":[443]"#, r#""ports":[70000]"#),
        good.replace(r#"{"binding""#, r#" {"binding""#),
        good.replace(r#""created_at":1"#, r#""created_at":1.0e0"#),
        good.replace(r#""kind":"value","tags":[]"#, r#""tags":[],"kind":"value""#),
    ] {
        assert_eq!(
            open_item(&home, &forge(&bad), &key).unwrap_err(),
            Code::SecretFormatUnsupported,
            "{bad}"
        );
    }
}

#[test]
fn nothing_secret_prints() {
    let plain = value_plain(VALUE);
    let printed = format!("{plain:?} {:?}", external_plain());
    assert!(!printed.contains("not-a-real-token"), "{printed}");
    assert!(!printed.contains("bm90LWEtcmVhbC10b2tlbi0wMDAx"));
    assert!(
        !printed.contains("agents/example-api"),
        "external path: {printed}"
    );
    let key = ItemKey::from_bytes(&[0xab; 32]).unwrap();
    let uvk = bma_vault::UserVaultKey::generate(&mut stream(1, 64)).unwrap();
    let recovery = RecoveryKey::generate(&mut stream(3, 32)).unwrap();
    let printed = format!(
        "{key:?} {uvk:?} {recovery:?} {:?}",
        KeyPair::derive(&[1; 32]).unwrap()
    );
    assert!(
        !printed.contains("abab") && !printed.contains(recovery.to_display().as_str()),
        "{printed}"
    );
    assert_eq!(format!("{key:?}"), "ItemKey([redacted])");
}
