//! RFC 9180 test vector A.3.1 (DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, base mode),
//! through every step of the schedule. The AEAD differs from the format's AES-256-GCM only in its
//! id and key length, which `key_schedule` takes as arguments.

use aes_gcm::Aes128Gcm;
use aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};

use super::*;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

const IKM_E: &str = "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e";
const IKM_R: &str = "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550";
const SK_E: &str = "4995788ef4b9d6132b249ce59a77281493eb39af373d236a1fe415cb0c2d7beb";
const SK_R: &str = "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2";
const PK_E: &str = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
const PK_R: &str = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0";
const SHARED: &str = "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8";
const INFO: &str = "4f6465206f6e2061204772656369616e2055726e";
const KEY: &str = "868c066ef58aae6dc589b6cfdd18f97e";
const BASE_NONCE: &str = "4e0bc5018beba4bf004cca59";
const PT: &str = "4265617574792069732074727574682c20747275746820626561757479";
const AAD: &str = "436f756e742d30";
const CT: &str =
    "5ad590bb8baa577f8619db35a36311226a896e7342a6d836d8b7bcd2f20b6c7f9076ac232e3ab2523f39513434";

#[test]
fn derive_key_pair_matches_a3() {
    let sender = KeyPair::derive(&unhex(IKM_E)).unwrap();
    let receiver = KeyPair::derive(&unhex(IKM_R)).unwrap();
    assert_eq!(sender.secret_bytes()[..], unhex(SK_E)[..]);
    assert_eq!(receiver.secret_bytes()[..], unhex(SK_R)[..]);
    assert_eq!(sender.public_key()[..], unhex(PK_E)[..]);
    assert_eq!(receiver.public_key()[..], unhex(PK_R)[..]);
}

#[test]
fn schedule_and_first_encryption_match_a3() {
    let sender = KeyPair::derive(&unhex(IKM_E)).unwrap();
    let receiver = KeyPair::derive(&unhex(IKM_R)).unwrap();
    let dh = sender.diffie_hellman(receiver.public_key()).unwrap();
    let shared = shared_secret(&dh, sender.public_key(), receiver.public_key()).unwrap();
    assert_eq!(shared[..], unhex(SHARED)[..]);
    // The receiver's side reaches the same secret.
    let back = receiver.diffie_hellman(sender.public_key()).unwrap();
    assert_eq!(back[..], dh[..]);

    let (key, nonce) = key_schedule(&shared, &unhex(INFO), [0x00, 0x01]).unwrap();
    assert_eq!(key[..], unhex(KEY)[..]);
    assert_eq!(nonce[..], unhex(BASE_NONCE)[..]);

    let cipher = Aes128Gcm::new_from_slice(&key).unwrap();
    let sealed = cipher
        .encrypt(
            &Nonce::<Aes128Gcm>::try_from(&nonce[..]).unwrap(),
            Payload {
                msg: &unhex(PT),
                aad: &unhex(AAD),
            },
        )
        .unwrap();
    assert_eq!(sealed, unhex(CT));
}

#[test]
fn format_suite_round_trips_and_binds_info_and_aad() {
    let receiver = KeyPair::derive(&[7u8; 32]).unwrap();
    let ephemeral = KeyPair::derive(&[9u8; 32]).unwrap();
    let (enc, sealed) =
        seal_with_ephemeral(receiver.public_key(), b"info", b"aad", b"plain", &ephemeral).unwrap();
    let opened = open(&receiver, &enc, b"info", b"aad", &sealed).unwrap();
    assert_eq!(&opened[..], b"plain");
    for (info, aad) in [(&b"inf0"[..], &b"aad"[..]), (b"info", b"aaD")] {
        assert_eq!(
            open(&receiver, &enc, info, aad, &sealed).unwrap_err(),
            Code::SecretDecryptFailed
        );
    }
    let other = KeyPair::derive(&[8u8; 32]).unwrap();
    assert_eq!(
        open(&other, &enc, b"info", b"aad", &sealed).unwrap_err(),
        Code::SecretDecryptFailed
    );
}

#[test]
fn a_point_off_the_curve_is_refused() {
    let mut bad = [0u8; 65];
    bad[0] = 0x04;
    bad[64] = 1;
    assert_eq!(
        check_public_key(&bad).unwrap_err(),
        Code::SecretValueInvalid
    );
    let receiver = KeyPair::derive(&[7u8; 32]).unwrap();
    assert_eq!(
        open(&receiver, &bad, b"", b"", &[0u8; 32]).unwrap_err(),
        Code::SecretDecryptFailed
    );
    assert!(KeyPair::from_secret_bytes(&[0u8; 32]).is_err());
    assert!(KeyPair::from_secret_bytes(&[0xffu8; 32]).is_err());
}
