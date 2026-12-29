//! Builds `vectors/vault-v1.json` from fixed inputs. `tests/vectors.rs` checks the committed
//! file against this, and checks the bytes against the format's text by hand-written AAD, info
//! and statement strings, so a change to either side is caught.

use bma_types::BasicKey;
use bma_vault::envelope::{self, KdfCost};
use bma_vault::hpke::{self, Decapsulator, KeyPair};
use bma_vault::item::seal_item_with_nonce;
use bma_vault::{ItemKey, RecipientKind, RecoveryKey, UserVaultKey, attest, wrap_item_key};
use serde_json::{Value, json};

use super::{
    ADAPTER, ITEM, ORG, address, external_plain, hex, pair_plain, stream, unhex, value_plain,
};

/// RFC 9180 A.3 key inputs, reused for the format suite's own HPKE vector.
pub const A3_IKM_E: &str = "4270e54ffd08d79d5928020af4686d8f6b7d35dbe470265f1f5aa22816ce860e";
pub const A3_IKM_R: &str = "668b37171f1072f3cf12ea8a236a45df23fc13b82af3609ad1e354f6ef817550";
pub const A3_PK_EM: &str = "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e5b7f951c0900be863c403ce65c9bfcb9382657222d18c4";
pub const A3_PK_RM: &str = "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0";
pub const PASSPHRASE: &str = "correct horse battery staple";

/// The UVK every envelope and attestation vector uses: 64 bytes of stream 0x40.
pub fn uvk() -> UserVaultKey {
    UserVaultKey::generate(&mut stream(0x40, 64)).unwrap()
}

/// The device key of the device envelope vector.
pub fn device() -> KeyPair {
    KeyPair::derive(&[0x51; 32]).unwrap()
}

/// The helper key of the wrap and attestation vectors.
pub fn helper() -> KeyPair {
    KeyPair::derive(&[0x61; 32]).unwrap()
}

pub fn item_key() -> ItemKey {
    ItemKey::from_bytes(&[0x11; 32]).unwrap()
}

fn hpke_vector() -> Value {
    let sender = KeyPair::derive(&unhex(A3_IKM_E)).unwrap();
    let receiver = KeyPair::derive(&unhex(A3_IKM_R)).unwrap();
    let (enc, ct) = hpke::seal_with_ephemeral(
        receiver.public_key(),
        b"info",
        b"aad",
        b"plaintext",
        &sender,
    )
    .unwrap();
    json!({
        "name": "suite-v1-with-rfc9180-a3-keys",
        "ikm_e": A3_IKM_E, "ikm_r": A3_IKM_R, "pk_em": A3_PK_EM, "pk_rm": A3_PK_RM,
        "info": hex(b"info"), "aad": hex(b"aad"), "pt": hex(b"plaintext"),
        "enc": hex(&enc), "ct": hex(&ct),
    })
}

fn item_vector(name: &str, plain: &bma_vault::ItemPlain, nonce: [u8; 12]) -> Value {
    let address = address(ORG, ITEM, 3);
    let sealed = seal_item_with_nonce(&address, plain, &item_key(), &nonce).unwrap();
    assert!(bma_vault::open_item(&address, &sealed, &item_key()).is_ok());
    json!({
        "name": name, "org": ORG, "item": ITEM, "version": 3,
        "item_key": hex(&[0x11; 32]), "nonce": hex(&nonce),
        "aad": format!(r#"{{"ctx":"bma-vault/v1/item","item":"{ITEM}","org":"{ORG}","version":3}}"#),
        "plain": String::from_utf8(sealed_plain(plain)).unwrap(),
        "sealed": hex(&sealed),
    })
}

/// The plaintext text, rebuilt by opening: the crate does not expose its encoder.
fn sealed_plain(plain: &bma_vault::ItemPlain) -> Vec<u8> {
    let address = address(ORG, ITEM, 3);
    let sealed = seal_item_with_nonce(&address, plain, &item_key(), &[0; 12]).unwrap();
    let cipher = <aes_gcm::Aes256Gcm as aes_gcm::KeyInit>::new_from_slice(&[0x11; 32]).unwrap();
    let aad = format!(r#"{{"ctx":"bma-vault/v1/item","item":"{ITEM}","org":"{ORG}","version":3}}"#);
    aes_gcm::aead::Aead::decrypt(
        &cipher,
        &aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::try_from(&[0u8; 12][..]).unwrap(),
        aes_gcm::aead::Payload {
            msg: &sealed[14..],
            aad: aad.as_bytes(),
        },
    )
    .unwrap()
}

fn wrap_vector() -> Value {
    let helper = helper();
    let wrap = wrap_item_key(
        &address(ORG, ITEM, 3),
        &item_key(),
        helper.public_key(),
        &mut stream(0x71, 32),
    )
    .unwrap();
    let recipient = bma_vault::format::sha256_hex(helper.public_key());
    json!({
        "name": "item-key-to-helper", "org": ORG, "item": ITEM, "version": 3,
        "item_key": hex(&[0x11; 32]), "recipient_ikm": hex(&[0x61; 32]),
        "recipient_public": hex(helper.public_key()), "random": hex(&stream(0x71, 32).0),
        "info": format!(r#"{{"ctx":"bma-vault/v1/wrap","item":"{ITEM}","org":"{ORG}","recipient":"{recipient}","version":3}}"#),
        "wrap": hex(&wrap),
    })
}

fn envelope_vectors(uvk: &UserVaultKey) -> Value {
    let fingerprint = uvk.public().fingerprint();
    let aad = |kind: &str| {
        format!(r#"{{"ctx":"bma-vault/v1/envelope","kind":"{kind}","uvk":"{fingerprint}"}}"#)
    };
    let passphrase =
        envelope::seal_passphrase(uvk, PASSPHRASE, KdfCost::FLOOR, &mut stream(0x81, 28)).unwrap();
    let device_key = device();
    let device =
        envelope::seal_device(uvk, device_key.public_key(), &mut stream(0x91, 32)).unwrap();
    let recovery_key = RecoveryKey::generate(&mut stream(0xa1, 32)).unwrap();
    let recovery = envelope::seal_recovery(uvk, &recovery_key, &mut stream(0xc1, 12)).unwrap();
    json!([
        { "name": "passphrase-floor-cost", "kind": "passphrase", "passphrase": PASSPHRASE,
          "cost": { "m_kib": 32768, "t": 2, "p": 1 }, "random": hex(&stream(0x81, 28).0),
          "aad": aad("passphrase"), "envelope": hex(&passphrase) },
        { "name": "device", "kind": "device", "device_ikm": hex(&[0x51; 32]),
          "device_public": hex(device_key.public_key()), "random": hex(&stream(0x91, 32).0),
          "info": aad("device"), "envelope": hex(&device) },
        { "name": "recovery", "kind": "recovery", "recovery_key": recovery_key.to_display().as_str(),
          "recovery_bytes": hex(&stream(0xa1, 32).0), "random": hex(&stream(0xc1, 12).0),
          "aad": aad("recovery"), "envelope": hex(&recovery) },
    ])
}

fn attestation_vector(uvk: &UserVaultKey) -> Value {
    let helper = helper();
    let org = ORG.parse().unwrap();
    let item = ITEM.parse().unwrap();
    let row = attest(
        uvk,
        org,
        item,
        RecipientKind::Helper,
        helper.public_key(),
        None,
        1_893_456_000,
    )
    .unwrap();
    let fingerprint = bma_vault::format::sha256_hex(helper.public_key());
    json!({
        "name": "helper-attested-by-uvk", "org": ORG, "item": ITEM, "kind": "helper",
        "recipient_public": hex(helper.public_key()), "added_at": 1_893_456_000u64,
        "signer_public": hex(&row.signer),
        "statement": format!(r#"{{"added_at":1893456000,"ctx":"bma-vault/v1/recipient","item":"{ITEM}","kind":"helper","org":"{ORG}","recipient_key_sha256":"{fingerprint}"}}"#),
        "signature_der": hex(&row.signature),
    })
}

fn version_vector(uvk: &UserVaultKey) -> Value {
    let address = address(ORG, ITEM, 3);
    let sealed = seal_item_with_nonce(
        &address,
        &value_plain(super::VALUE),
        &item_key(),
        &[0x21; 12],
    )
    .unwrap();
    let digest = bma_vault::format::sha256_hex(&sealed);
    json!({
        "name": "value-item-version-signed-by-uvk", "org": ORG, "item": ITEM, "version": 3,
        "ciphertext_sha256": digest.clone(),
        "statement": format!(r#"{{"ciphertext_sha256":"{digest}","ctx":"bma-vault/v1/item-version","item":"{ITEM}","org":"{ORG}","version":3}}"#),
        "signer_public": hex(&uvk.public().signing),
        "signature_der": hex(&bma_vault::sign_version(uvk, &address, &sealed).unwrap()),
    })
}

/// The whole file.
pub fn vectors() -> Value {
    let uvk = uvk();
    json!({
        "schema": 1,
        "format": 1,
        "suite": "HPKE DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; base mode",
        "note": "Every value here is made up. `random` is the byte stream the operation drew, in order.",
        "hpke": [hpke_vector()],
        "uvk": { "random": hex(&stream(0x40, 64).0), "hpke_public": hex(&uvk.public().hpke),
                 "signing_public": hex(&uvk.public().signing), "fingerprint": uvk.public().fingerprint() },
        "items": [
            item_vector("value-item", &value_plain(super::VALUE), [0x21; 12]),
            item_vector("external-item", &external_plain(), [0x22; 12]),
            item_vector(
                "pair-item",
                &pair_plain("made-up-token:x-oauth-basic", BasicKey::Username),
                [0x23; 12],
            ),
        ],
        "wraps": [wrap_vector()],
        "envelopes": envelope_vectors(&uvk),
        "attestations": [attestation_vector(&uvk)],
        "versions": [version_vector(&uvk)],
        "adapter_item": ADAPTER,
    })
}
