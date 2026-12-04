//! [`GcpConfig`] and the rules its values must meet, so that no value can change the path of a
//! request: each one lands in a URL path.

use std::path::PathBuf;

use super::text::encode;
use crate::name::ObjectName;

/// Where the root key and the bucket are, and how this workload proves who it is. Plain values:
/// the binary reads them from its environment, this crate reads none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GcpConfig {
    /// The Google Cloud project id.
    pub project: String,
    /// The key ring's location (`europe-west1`, `global`).
    pub location: String,
    /// The key ring.
    pub key_ring: String,
    /// The root key in the ring.
    pub key: String,
    /// The key store bucket.
    pub bucket: String,
    /// The workload identity provider's audience:
    /// `//iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`.
    pub audience: String,
    /// The projected service account token's file.
    pub token_file: PathBuf,
    /// A service account to impersonate with the federated token, if the pool grants none
    /// directly.
    pub impersonate: Option<String>,
    /// Prepended to every object name in the bucket (`""`, or `staging/`).
    pub object_prefix: String,
}

fn plain(text: &str, extra: &[u8]) -> bool {
    !text.is_empty()
        && text.len() <= 255
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || extra.contains(&b))
}

/// Cloud Storage's bucket name rule: 3 to 63 characters (up to 222 when dotted, each dotted
/// part at most 63), lowercase letters, digits, `-`, `_` and `.`, starting and ending with a
/// letter or digit, no empty dotted part (so never `.`, `..` or `a..b`).
fn bucket_valid(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    let edge = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let max = if bucket.contains('.') { 222 } else { 63 };
    (3..=max).contains(&bucket.len())
        && edge(bytes.first())
        && edge(bytes.last())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && bucket
            .split('.')
            .all(|part| !part.is_empty() && part.len() <= 63)
}

/// Whether every value fits the APIs' own rules.
pub(crate) fn config_valid(config: &GcpConfig) -> bool {
    let prefix_ok = config.object_prefix.is_empty()
        || config
            .object_prefix
            .strip_suffix('/')
            .is_some_and(|base| ObjectName::new(base).is_ok());
    plain(&config.project, b"")
        && plain(&config.location, b"")
        && plain(&config.key_ring, b"")
        && plain(&config.key, b"")
        && bucket_valid(&config.bucket)
        && config
            .impersonate
            .as_deref()
            .is_none_or(|sa| plain(sa, b".@"))
        && !config.audience.is_empty()
        && prefix_ok
}

/// `projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>`.
pub(crate) fn key_path(config: &GcpConfig) -> String {
    format!(
        "projects/{}/locations/{}/keyRings/{}/cryptoKeys/{}",
        config.project, config.location, config.key_ring, config.key
    )
}

/// The paths a request may take for one config, and no others: the token exchange, the
/// impersonated account's token (with impersonation), the root key's encrypt and decrypt, and
/// the bucket's listing, uploads and objects. Checked on the parsed URL the broker sends, whose
/// dot segments are already resolved. (The broker's own segment scope cannot express this: an
/// object name is one segment with encoded slashes, which it refuses.)
pub(crate) struct Paths {
    exact: Vec<String>,
    objects: String,
}

impl Paths {
    pub(crate) fn new(config: &GcpConfig) -> Self {
        let key = key_path(config);
        let bucket = &config.bucket;
        let mut exact = vec![
            "/v1/token".to_owned(),
            format!("/v1/{key}:encrypt"),
            format!("/v1/{key}:decrypt"),
            format!("/storage/v1/b/{bucket}/o"),
            format!("/upload/storage/v1/b/{bucket}/o"),
        ];
        if let Some(account) = &config.impersonate {
            exact.push(format!(
                "/v1/projects/-/serviceAccounts/{}:generateAccessToken",
                encode(account)
            ));
        }
        Self {
            exact,
            objects: format!("/storage/v1/b/{bucket}/o/"),
        }
    }

    /// Whether `path` is one of them. An object path is the bucket's, then one segment.
    pub(crate) fn admits(&self, path: &str) -> bool {
        self.exact.iter().any(|exact| exact == path)
            || path
                .strip_prefix(&self.objects)
                .is_some_and(|object| !object.is_empty() && !object.contains('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_admit_only_this_bucket_and_key() {
        let config = GcpConfig {
            project: "p".into(),
            location: "l".into(),
            key_ring: "r".into(),
            key: "k".into(),
            bucket: "bucket".into(),
            audience: "a".into(),
            token_file: PathBuf::from("t"),
            impersonate: Some("sa@p.iam.gserviceaccount.com".into()),
            object_prefix: String::new(),
        };
        let paths = Paths::new(&config);
        for good in [
            "/v1/token",
            "/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k:encrypt",
            "/v1/projects/-/serviceAccounts/sa%40p.iam.gserviceaccount.com:generateAccessToken",
            "/storage/v1/b/bucket/o",
            "/storage/v1/b/bucket/o/dk%2Fa%2F1",
            "/upload/storage/v1/b/bucket/o",
        ] {
            assert!(paths.admits(good), "{good}");
        }
        for bad in [
            "/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k2:encrypt",
            "/v1/projects/p/locations/l/keyRings/r/cryptoKeys/k",
            "/v1/projects/-/serviceAccounts/other:generateAccessToken",
            "/storage/v1/b/bucket2/o/x",
            "/storage/v1/b/bucket/o/",
            "/storage/v1/b/bucket/o/a/b",
            "/storage/v1/b/bucket",
            "/upload/storage/v1/b/other/o",
        ] {
            assert!(!paths.admits(bad), "{bad}");
        }
    }

    #[test]
    fn bucket_names_follow_cloud_storage() {
        for bad in [
            ".", "..", "ab", "a..b", "-ab", "ab-", ".abc", "abc.", "ABC", "a/b", "a b",
        ] {
            assert!(!bucket_valid(bad), "{bad}");
        }
        let long = "a".repeat(64);
        assert!(!bucket_valid(&long));
        for good in ["abc", "key-store_1", "keys.example.com", &"a".repeat(63)] {
            assert!(bucket_valid(good), "{good}");
        }
    }
}
