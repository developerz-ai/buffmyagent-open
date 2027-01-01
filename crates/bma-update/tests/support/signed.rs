//! The keys and the four signed files of a release channel, made at run time. A test changes one thing
//! and signs again. Shared with the end-to-end tests of `bins/helper`.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bma_update::updater::TARGET;
use bma_update::verify::{Files, KEYS, MANIFEST};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256, Sha512};

/// A new key.
pub fn key() -> SigningKey {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    SigningKey::from_bytes(&seed)
}

fn joined(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn blob(key: &SigningKey) -> Vec<u8> {
    joined(&[b"ssh-ed25519", key.verifying_key().as_bytes()])
}

/// The public key as OpenSSH writes it.
pub fn line(key: &SigningKey) -> String {
    format!("ssh-ed25519 {} test", STANDARD.encode(blob(key)))
}

/// What `ssh-keygen -Y sign -n <namespace>` writes for `file`.
pub fn sign(key: &SigningKey, namespace: &str, file: &[u8]) -> Vec<u8> {
    let namespace = namespace.as_bytes();
    let hash = Sha512::digest(file);
    let signed = [
        b"SSHSIG".as_slice(),
        &joined(&[namespace, b"", b"sha512", &hash]),
    ]
    .concat();
    let signature = joined(&[b"ssh-ed25519", &key.sign(&signed).to_bytes()]);
    let whole = [
        b"SSHSIG\0\0\0\x01".as_slice(),
        &joined(&[&blob(key), namespace, b"", b"sha512", &signature]),
    ]
    .concat();
    let text = STANDARD.encode(whole);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(70)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
        lines.join("\n")
    )
    .into_bytes()
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn gzip(program: &[u8]) -> Vec<u8> {
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    packed.write_all(program).unwrap();
    packed.finish().unwrap()
}

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Everything a release says. `Spec::new` is one a helper takes.
#[derive(Clone)]
pub struct Spec {
    pub root: SigningKey,
    pub online: SigningKey,
    /// Who signs `keys.json`, and who the manifest: another than the two above in an attack.
    pub keys_signer: SigningKey,
    pub manifest_signer: SigningKey,
    pub serial: u64,
    pub expires_at: u64,
    pub product: String,
    pub channel: String,
    pub version: String,
    pub signed_at: u64,
    pub min_supported: String,
    pub rollout: u8,
    pub url: String,
    /// The packed program, and what the manifest says of it when that is not the truth.
    pub packed: Vec<u8>,
    pub sha256: Option<String>,
    pub size: Option<usize>,
}

impl Spec {
    pub fn new() -> Self {
        let (root, online) = (key(), key());
        Self {
            keys_signer: root.clone(),
            manifest_signer: online.clone(),
            root,
            online,
            serial: 3,
            expires_at: now() + 3600,
            product: "helper".to_owned(),
            channel: "stable".to_owned(),
            version: "2.0.0".to_owned(),
            signed_at: now(),
            min_supported: "0.1.0".to_owned(),
            rollout: 100,
            url: "https://127.0.0.1/program.gz".to_owned(),
            packed: gzip(b"#!/bin/sh\nexit 1\n"),
            sha256: None,
            size: None,
        }
    }

    pub fn keys_json(&self) -> Vec<u8> {
        let (serial, online, expires) = (self.serial, line(&self.online), self.expires_at);
        format!(
            "{{\n  \"serial\": {serial},\n  \"online_key\": \"{online}\",\n  \"expires_at\": {expires}\n}}\n"
        )
        .into_bytes()
    }

    pub fn manifest_json(&self) -> Vec<u8> {
        serde_json::json!({
            "product": self.product,
            "channel": self.channel,
            "version": self.version,
            "signed_at": self.signed_at,
            "min_supported": self.min_supported,
            "rollout_percent": self.rollout,
            "targets": { TARGET.unwrap(): {
                "url": self.url,
                "sha256": self.sha256.clone().unwrap_or_else(|| sha256(&self.packed)),
                "size": self.size.unwrap_or(self.packed.len()),
            } },
        })
        .to_string()
        .into_bytes()
    }

    pub fn files(&self) -> Files {
        let (keys, manifest) = (self.keys_json(), self.manifest_json());
        Files {
            keys_sig: sign(&self.keys_signer, KEYS, &keys).into(),
            manifest_sig: sign(&self.manifest_signer, MANIFEST, &manifest).into(),
            keys: keys.into(),
            manifest: manifest.into(),
        }
    }
}
