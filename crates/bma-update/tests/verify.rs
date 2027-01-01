//! The chain, rule by rule: each case is a release a helper takes, with one thing wrong.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use bma_update::manifest::{Keys, Manifest, Target};
use bma_update::sshsig::{public_key, verifies};
use bma_update::verify::{Expect, Files, KEYS, MANIFEST, Refused, chain, file};
use support::{Spec, key, line, now, sha256, sign};

/// `spec`'s files as a stable helper that has seen serial 3 and the moment `seen` judges them.
fn judged(spec: &Spec, files: &Files, seen: u64) -> Result<(Keys, Manifest), Refused> {
    let root = spec.root.verifying_key();
    chain(
        files,
        &Expect {
            root: &root,
            product: "helper",
            channel: "stable",
            serial: 3,
            signed_at: seen,
            now: now(),
        },
    )
}

fn refusal(change: impl FnOnce(&mut Spec)) -> Refused {
    let mut spec = Spec::new();
    let seen = spec.signed_at;
    change(&mut spec);
    judged(&spec, &spec.files(), seen).unwrap_err()
}

#[test]
fn a_release_in_order_is_taken() {
    let spec = Spec::new();
    let (keys, manifest) = judged(&spec, &spec.files(), spec.signed_at).unwrap();
    assert_eq!(keys.serial, 3);
    assert_eq!(manifest.version.to_string(), "2.0.0");
}

#[test]
fn an_unknown_signer_is_refused() {
    assert_eq!(refusal(|s| s.keys_signer = key()), Refused::KeysSignature);
    assert_eq!(
        refusal(|s| s.manifest_signer = key()),
        Refused::ManifestSignature
    );
    // A whole release of somebody else's, in order in itself.
    let (own, other) = (Spec::new(), Spec::new());
    assert_eq!(
        judged(&own, &other.files(), 0).unwrap_err(),
        Refused::KeysSignature
    );
}

#[test]
fn an_expired_online_key_is_refused() {
    assert_eq!(refusal(|s| s.expires_at = now() - 1), Refused::KeyExpired);
}

#[test]
fn a_manifest_signed_by_the_root_is_refused() {
    let signer = |s: &mut Spec| s.manifest_signer = s.root.clone();
    assert_eq!(refusal(signer), Refused::ManifestSignature);
}

/// The online key is no root: it cannot name its own successor.
#[test]
fn keys_signed_by_the_online_key_are_refused() {
    let signer = |s: &mut Spec| s.keys_signer = s.online.clone();
    assert_eq!(refusal(signer), Refused::KeysSignature);
}

#[test]
fn keys_from_before_a_rotation_are_refused() {
    assert_eq!(refusal(|s| s.serial = 2), Refused::KeysReplayed);
}

#[test]
fn another_product_or_channel_is_refused() {
    let other = |s: &mut Spec| s.product = "companion".to_owned();
    assert_eq!(refusal(other), Refused::OtherProduct);
    let other = |s: &mut Spec| s.channel = "beta".to_owned();
    assert_eq!(refusal(other), Refused::OtherChannel);
}

#[test]
fn an_older_manifest_and_one_from_the_future_are_refused() {
    assert_eq!(refusal(|s| s.signed_at -= 1), Refused::ManifestOlder);
    let ahead = |s: &mut Spec| s.signed_at = now() + 2 * 24 * 60 * 60;
    assert_eq!(refusal(ahead), Refused::ManifestAhead);
}

#[test]
fn one_changed_byte_in_any_of_the_files_is_refused() {
    let spec = Spec::new();
    let whole = spec.files();
    for n in 0..4 {
        let kept = nth(&mut whole.clone(), n).clone();
        for at in 0..kept.len() {
            let mut bytes = kept.to_vec();
            // Another letter, so that text stays text and base64 stays base64.
            bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
            let mut files = whole.clone();
            *nth(&mut files, n) = bytes.into();
            // The key a signature file names is not read: a change there changes nothing.
            let harmless = n % 2 == 1 && in_named_key(&kept, at);
            let outcome = judged(&spec, &files, spec.signed_at);
            assert!(outcome.is_err() || harmless, "file {n}, byte {at}");
        }
    }
}

/// Keys, their signature, the manifest, its signature.
fn nth(files: &mut Files, n: usize) -> &mut bytes::Bytes {
    match n {
        0 => &mut files.keys,
        1 => &mut files.keys_sig,
        2 => &mut files.manifest,
        _ => &mut files.manifest_sig,
    }
}

/// Whether the byte at `at` of an armored signature encodes part of the public key it names: bytes
/// 14 to 65 of the blob, so characters 18 to 88 of the text after the first line.
fn in_named_key(armored: &[u8], at: usize) -> bool {
    let first = armored.iter().position(|byte| *byte == b'\n').unwrap() + 1;
    at.checked_sub(first)
        .map(|at| at - at / 71)
        .is_some_and(|character| (18..88).contains(&character))
}

#[test]
fn a_file_with_another_hash_or_length_is_refused() {
    let bytes = b"the program";
    let target = Target {
        url: String::new(),
        sha256: sha256(bytes),
        size: bytes.len() as u64,
    };
    assert_eq!(file(&target, bytes), Ok(()));
    assert_eq!(file(&target, b"the progr4m"), Err(Refused::Hash));
    // Each alone: the hash of the longer file is right, and still it is not the file.
    let longer = b"the program and more";
    let target = Target {
        sha256: sha256(longer),
        ..target
    };
    assert_eq!(file(&target, longer), Err(Refused::Size));
}

/// A signature says what kind of file it is on.
#[test]
fn a_signature_counts_for_its_own_kind_of_file_and_whole() {
    let signer = key();
    let signature = sign(&signer, KEYS, b"text");
    let public = signer.verifying_key();
    assert!(verifies(&public, KEYS, b"text", &signature));
    assert!(!verifies(&public, MANIFEST, b"text", &signature));
    assert!(!verifies(
        &public,
        KEYS,
        b"text",
        &signature[..signature.len() / 2]
    ));
    assert!(!verifies(&public, KEYS, b"text", b""));
}

#[test]
fn only_an_ed25519_line_is_a_key() {
    let good = line(&key());
    assert!(public_key(&good).is_some());
    assert!(public_key(&good.replace("ssh-ed25519 ", "ssh-rsa ")).is_none());
    assert!(public_key(&format!("# {good}")).is_none());
    assert!(public_key("ssh-ed25519 AAAA").is_none());
    assert!(public_key("").is_none());
}
