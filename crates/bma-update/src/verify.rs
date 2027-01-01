//! The whole chain, from the root key compiled in to the hash of the program. Nothing of a file is
//! used before its signature holds.
//!
//! | Checked | Refused as |
//! |---|---|
//! | `keys.json` is signed by the root | [`Refused::KeysSignature`] |
//! | it is not older than the last one seen: one from before a rotation still names the old key | [`Refused::KeysReplayed`] |
//! | the online key it names has not expired | [`Refused::KeyExpired`] |
//! | `manifest.json` is signed by that online key; the root's own signature is none | [`Refused::ManifestSignature`] |
//! | it is for this product and this channel, the ones compiled in | [`Refused::OtherProduct`], [`Refused::OtherChannel`] |
//! | it was not signed before the last one seen, nor in the future | [`Refused::ManifestOlder`], [`Refused::ManifestAhead`] |
//! | the file has the length and the hash the manifest names | [`Refused::Size`], [`Refused::Hash`] |
//!
//! That a version is not below the installed one is asked where an offer is made (`updater.rs`).

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use crate::manifest::{Keys, Manifest, Target};
use crate::sshsig::{public_key, verifies};

/// The namespace of a signature on `keys.json`.
pub const KEYS: &str = "buffmyagent-keys";
/// The namespace of a signature on `manifest.json`.
pub const MANIFEST: &str = "buffmyagent-manifest";

/// How far ahead of this machine's clock a manifest may be signed. One from the year 2100 would
/// otherwise be the newest ever seen, and no later one would count.
const AHEAD: u64 = 24 * 60 * 60;

/// Why a release was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// Not the root's signature.
    #[error("keys.json is not signed by the release root key")]
    KeysSignature,
    /// Lower than the last serial seen.
    #[error("keys.json is older than the last one seen here")]
    KeysReplayed,
    /// Past its date.
    #[error("the release key has expired")]
    KeyExpired,
    /// Not the online key's signature.
    #[error("the manifest is not signed by the release key")]
    ManifestSignature,
    /// Signed, but not what it should be.
    #[error("{0} is signed and cannot be read")]
    Unreadable(&'static str),
    /// Another product.
    #[error("the manifest is for another product")]
    OtherProduct,
    /// Another channel.
    #[error("the manifest is for another channel")]
    OtherChannel,
    /// Signed before the last one seen.
    #[error("the manifest is older than the last one seen here")]
    ManifestOlder,
    /// Signed in the future.
    #[error("the manifest is signed in the future: is this machine's clock right?")]
    ManifestAhead,
    /// Another length.
    #[error("the downloaded file has not the size the manifest names")]
    Size,
    /// Another hash.
    #[error("the downloaded file has not the hash the manifest names")]
    Hash,
}

/// The four files of a channel, as fetched.
#[derive(Clone, Debug, Default)]
pub struct Files {
    /// `keys.json`.
    pub keys: Bytes,
    /// `keys.json.sig`.
    pub keys_sig: Bytes,
    /// `manifest.json`.
    pub manifest: Bytes,
    /// `manifest.json.sig`.
    pub manifest_sig: Bytes,
}

/// What a manifest is held against.
#[derive(Clone, Copy, Debug)]
pub struct Expect<'a> {
    /// The root key.
    pub root: &'a VerifyingKey,
    /// This program.
    pub product: &'a str,
    /// Its channel.
    pub channel: &'a str,
    /// The highest `serial` seen.
    pub serial: u64,
    /// The newest `signed_at` seen.
    pub signed_at: u64,
    /// Now, epoch seconds.
    pub now: u64,
}

/// `keys.json`, once it is the root's and not one from before the last one seen. It may have expired.
///
/// # Errors
///
/// The first two rows of the module's table.
pub fn keys(files: &Files, expect: &Expect<'_>) -> Result<Keys, Refused> {
    if !verifies(expect.root, KEYS, &files.keys, &files.keys_sig) {
        return Err(Refused::KeysSignature);
    }
    let keys: Keys =
        serde_json::from_slice(&files.keys).map_err(|_| Refused::Unreadable("keys.json"))?;
    if keys.serial < expect.serial {
        return Err(Refused::KeysReplayed);
    }
    Ok(keys)
}

/// The files, once every check held.
///
/// # Errors
///
/// The first [`Refused`] in the order of the module's table.
pub fn chain(files: &Files, expect: &Expect<'_>) -> Result<(Keys, Manifest), Refused> {
    let keys = keys(files, expect)?;
    if expect.now >= keys.expires_at {
        return Err(Refused::KeyExpired);
    }
    let online = public_key(&keys.online_key).ok_or(Refused::Unreadable("keys.json"))?;
    if !verifies(&online, MANIFEST, &files.manifest, &files.manifest_sig) {
        return Err(Refused::ManifestSignature);
    }
    let manifest: Manifest = serde_json::from_slice(&files.manifest)
        .map_err(|_| Refused::Unreadable("manifest.json"))?;
    if manifest.product != expect.product {
        return Err(Refused::OtherProduct);
    }
    if manifest.channel != expect.channel {
        return Err(Refused::OtherChannel);
    }
    if manifest.signed_at < expect.signed_at {
        return Err(Refused::ManifestOlder);
    }
    if manifest.signed_at > expect.now.saturating_add(AHEAD) {
        return Err(Refused::ManifestAhead);
    }
    Ok((keys, manifest))
}

/// Refuses a downloaded file that is not the one `target` names.
///
/// # Errors
///
/// [`Refused::Size`], [`Refused::Hash`].
pub fn file(target: &Target, bytes: &[u8]) -> Result<(), Refused> {
    if bytes.len() as u64 != target.size {
        return Err(Refused::Size);
    }
    if sha256(bytes) != target.sha256 {
        return Err(Refused::Hash);
    }
    Ok(())
}

/// Lowercase hex.
pub(crate) fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}
